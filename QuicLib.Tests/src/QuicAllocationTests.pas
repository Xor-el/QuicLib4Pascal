{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QuicAllocationTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  QlpQuicCongestionTypes,
  SysUtils,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  QlpBinaryPrimitives,
  QlpQuicCryptoTypes,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpHeaderProtection,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicCommonTypes,
  QlpQuicFrame,
  QlpRecoveryTypes,
  QlpAckManager,
  QlpICongestionController,
  QlpNewRenoController,
  QlpPacer,
  SupportQuicCrypto,
  SupportQuicAllocationCounter,
  SupportQuicRecovery,
  SupportQuicPair,
  QuicLibTestBase;

type
  /// <summary>
  /// QuicLib makes no allocation call for a valid packet: seal and mask, then unmask and open,
  /// over primitives that allocate nothing. What a real provider allocates is its own;
  /// DefaultQuicCryptoProviderTests holds the forwarder to adding nothing to it. Recovery in a
  /// steady state allocates nothing either.
  /// </summary>
  TTestQuicAllocation = class(TQuicLibTestCaseBase)
  published
    procedure TestCounterSeesAllocations;
    procedure TestPacketProtectionAllocatesNothing;
    procedure TestHeaderParsingAllocatesNothing;
    procedure TestSendingAndReceivingBookkeepingAllocatesNothing;
    procedure TestAcknowledgmentProcessingAllocatesNothing;
    procedure TestTracingAllocatesNothingInTheConnection;
  end;

implementation

const
  // a short header: first byte, eight-byte connection ID, four-byte packet number
  HeaderLength = 13;
  PnOffset = 9;
  TagLength = 16;
  PacketSize = 1200;
  PayloadLength = PacketSize - HeaderLength - TagLength;
  Packets = 64;

{ TTestQuicAllocation }

procedure TTestQuicAllocation.TestCounterSeesAllocations;
var
  LPointer: Pointer;
  LCount: Int64;
begin
  TSupportQuicAllocationCounter.Start;
  GetMem(LPointer, 100);
  ReallocMem(LPointer, 1000);
  LCount := TSupportQuicAllocationCounter.Stop;
  FreeMem(LPointer);
  CheckTrue(LCount >= 2, 'counted');
end;

procedure TTestQuicAllocation.TestPacketProtectionAllocatesNothing;
var
  LProvider: IQuicCryptoProvider;
  LSealKey, LOpenKey: IQuicPacketKey;
  LSealHeaderKey, LOpenHeaderKey: IQuicHeaderKey;
  LPacket: TBytes;
  LPnLength, LPlainLength, LI, LOpened: Int32;
  LNumber: UInt64;
  LCount: Int64;
begin
  // the primitives ignore algorithm and size, so one case covers QuicLib's own code
  LProvider := TSupportQuicCrypto.IdleProvider;
  LSealKey := LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm,
    TQuicSecretBuffer.From(RepeatByte($11, 16)), TQuicSecretBuffer.From(RepeatByte($22, 12)));
  LOpenKey := LProvider.CreatePacketKey(TQuicAeadAlgorithm.Aes128Gcm,
    TQuicSecretBuffer.From(RepeatByte($11, 16)), TQuicSecretBuffer.From(RepeatByte($22, 12)));
  LSealHeaderKey := LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128,
    TQuicSecretBuffer.From(RepeatByte($33, 16)));
  LOpenHeaderKey := LProvider.CreateHeaderKey(TQuicHeaderProtectionAlgorithm.Aes128,
    TQuicSecretBuffer.From(RepeatByte($33, 16)));
  LPacket := RepeatByte($5A, PacketSize);
  LOpened := 0;
  LCount := 0;
  // the first packet warms up the ciphers; the others are measured
  for LI := 0 to Packets do
  begin
    if LI = 1 then
      TSupportQuicAllocationCounter.Start;
    LNumber := UInt64(LI) + 1;
    LPacket[0] := $43;
    TBinaryPrimitives.WriteUInt32BigEndian(LPacket, PnOffset, UInt32(LNumber));
    LSealKey.Seal(LNumber, LPacket, 0, HeaderLength, PayloadLength);
    THeaderProtection.Protect(LSealHeaderKey, LPacket, 0, PacketSize, PnOffset);
    THeaderProtection.Unprotect(LOpenHeaderKey, LPacket, 0, PacketSize, PnOffset, LPnLength);
    if LOpenKey.TryOpen(LNumber, LPacket, 0, HeaderLength, PayloadLength + TagLength,
      LPlainLength) then
      Inc(LOpened);
  end;
  LCount := TSupportQuicAllocationCounter.Stop;
  CheckEquals(Packets + 1, LOpened, 'every packet opened');
  CheckEquals(PayloadLength, LPlainLength, 'payload length');
  CheckEquals(0, Integer(LCount), 'allocation calls');
end;

procedure TTestQuicAllocation.TestHeaderParsingAllocatesNothing;
var
  LDatagram: TBytes;
  LHeader: TQuicPacketHeader;
  LWalk: TCoalescedDatagram;
  LI, LParsed, LWalked: Int32;
  LCount: Int64;
begin
  // a version 1 Initial of one packet number byte, then a short header for the same connection
  LDatagram := DecodeHex('c000000001040102030400000500aabbccdd4001020304eeff');
  LParsed := 0;
  LWalked := 0;
  TSupportQuicAllocationCounter.Start;
  for LI := 1 to Packets do
  begin
    if TQuicPacketHeader.TryParse(LDatagram, 0, System.Length(LDatagram), 4, LHeader) and
      (LHeader.PacketType = TQuicPacketType.Initial) and (LHeader.DcidLength = 4) then
      Inc(LParsed);
    LWalk := TCoalescedDatagram.Create(LDatagram, 0, System.Length(LDatagram), 4);
    while LWalk.TryNext(LHeader) do
      Inc(LWalked);
  end;
  LCount := TSupportQuicAllocationCounter.Stop;
  CheckEquals(Packets, LParsed, 'every header parsed');
  CheckEquals(2 * Packets, LWalked, 'both packets walked');
  CheckEquals(0, Integer(LCount), 'allocation calls');
end;

procedure TTestQuicAllocation.TestSendingAndReceivingBookkeepingAllocatesNothing;
var
  LRecovery: TSupportQuicRecovery;
  LAcks: TAckManager;
  LPacer: TPacer;
  LController: ICongestionController;
  LSummary: TQuicAckSummary;
  LRtt: TQuicRttSnapshot;
  LNoRate: TQuicRateSample;
  LNow, LDeadline: TQuicInstant;
  LI: Int32;
  LCount: Int64;
begin
  LRecovery := nil;
  LAcks := nil;
  LPacer := nil;
  try
    LRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
    LAcks := TAckManager.Create(TQuicPacketSpace.ApplicationData, 25000);
    LPacer := TPacer.Create(1200, True);
    LController := TNewRenoController.Create(1200) as ICongestionController;
    // grows the ring once
    for LI := 0 to 299 do
      LRecovery.Send(TQuicPacketSpace.ApplicationData, 0);
    LRecovery.Ack(TQuicPacketSpace.ApplicationData, 100, [256, 302, 128, 254, 64, 126, 0, 62], 0);
    FillChar(LSummary, SizeOf(LSummary), 0);
    LSummary.NewlyAckedBytes := 1200;
    LSummary.LargestAckedSentAt := 1;
    LRtt := LRecovery.Detector.Rtt.Snapshot;
    LNoRate := Default(TQuicRateSample);
    TSupportQuicAllocationCounter.Start;
    for LI := 0 to Packets - 1 do
    begin
      LNow := TQuicInstant(LI) * 1000 + 200;
      LRecovery.Send(TQuicPacketSpace.ApplicationData, LNow);
      LRecovery.Detector.SetTimer(LNow);
      LRecovery.Detector.TryGetTimer(LDeadline);
      LAcks.OnPacketReceived(LNow, UInt64(LI), True);
      if LAcks.IsAckDue(LNow) then
        LAcks.OnAckSent(0);
      LController.OnPacketsAcked(LNow, LSummary, LRtt, LNoRate);
      LPacer.ReleaseTime(LNow, 1200, LController.CongestionWindow, 100000, 0);
      LPacer.OnPacketSent(1200);
    end;
    LCount := TSupportQuicAllocationCounter.Stop;
    CheckEquals(0, Integer(LCount), 'allocation calls');
  finally
    LPacer.Free;
    LAcks.Free;
    LRecovery.Free;
  end;
end;

procedure TTestQuicAllocation.TestAcknowledgmentProcessingAllocatesNothing;
var
  LRecovery: TSupportQuicRecovery;
  LViews: array[0..Packets - 1] of TQuicAckFrameView;
  LFirst: UInt64;
  LI, LAcked, LLost: Int32;
  LCount: Int64;
begin
  LRecovery := TSupportQuicRecovery.Create(TQuicSide.Server, 333000);
  try
    // grows the ring and the buffers once, by acknowledgments and by losses
    for LI := 0 to 299 do
      LRecovery.Send(TQuicPacketSpace.ApplicationData, 0);
    LRecovery.Ack(TQuicPacketSpace.ApplicationData, 100, [256, 302, 128, 254, 64, 126, 0, 62], 0);
    for LI := 0 to 9 do
      LRecovery.Send(TQuicPacketSpace.ApplicationData, 100);
    LRecovery.Ack(TQuicPacketSpace.ApplicationData, 200, 312, 312);
    // each frame names every fourth packet, so the ones between become lost
    LFirst := LRecovery.Detector.NextPacketNumber[TQuicPacketSpace.ApplicationData];
    for LI := 0 to 4 * Packets - 1 do
      LRecovery.Send(TQuicPacketSpace.ApplicationData, 200);
    for LI := 0 to Packets - 1 do
      LViews[LI] := TSupportQuicRecovery.AckView(TQuicPacketSpace.ApplicationData,
        [LFirst + UInt64(4 * LI + 3), LFirst + UInt64(4 * LI + 3)], 0);
    LAcked := 0;
    LLost := 0;
    TSupportQuicAllocationCounter.Start;
    for LI := 0 to Packets - 1 do
    begin
      LRecovery.Detector.OnAckReceived(1000, LViews[LI]);
      Inc(LAcked, LRecovery.Detector.AckedCount);
      Inc(LLost, LRecovery.Detector.RemovedCount);
    end;
    LCount := TSupportQuicAllocationCounter.Stop;
    CheckEquals(Packets, LAcked, 'every frame acknowledged one');
    CheckTrue(LLost > Packets, 'and losses followed');
    CheckEquals(0, Integer(LCount), 'allocation calls');
  finally
    LRecovery.Free;
  end;
end;

procedure TTestQuicAllocation.TestTracingAllocatesNothingInTheConnection;
var
  LCounts: array[Boolean] of Int64;
  LSetup: TSupportQuicSetup;
  LPair: TSupportQuicPair;
  LTraced: Boolean;
  LSide: TQuicSide;
  LI: Int32;
begin
  // the same exchange without a sink and with one that keeps nothing
  for LTraced := False to True do
  begin
    LSetup := TSupportQuicSetup.CreateMock;
    try
      LPair := LSetup.NewPair;
    finally
      LSetup.Free;
    end;
    try
      LPair.NoTrace := not LTraced;
      for LSide := Low(TQuicSide) to High(TQuicSide) do
        LPair.Recorder(LSide).Discard := True;
      LPair.Connect;
      CheckTrue(LPair.Handshake(2000000), 'the handshake');
      // the first rounds grow the buffers
      for LI := 1 to 50 do
      begin
        if LI = 11 then
          TSupportQuicAllocationCounter.Start;
        LPair.Client.Ping;
        LPair.RunFor(100000);
      end;
      LCounts[LTraced] := TSupportQuicAllocationCounter.Stop;
    finally
      LPair.Free;
    end;
  end;
  CheckEqualsInt64(LCounts[False], LCounts[True], 'allocation calls');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestQuicAllocation);
{$ELSE}
  RegisterTest(TTestQuicAllocation.Suite);
{$ENDIF FPC}

end.
