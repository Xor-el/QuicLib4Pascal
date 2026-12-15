{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit PacketProtectionBenchmark;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  TlpICryptoProvider,
  TlpCryptoDomainTypes,
  TlpSecretBuffer,
  TlpDefaultCryptoProvider,
  TlpOSCryptoProvider,
  TlpICryptoBackendReport,
  QlpBinaryPrimitives,
  QlpQuicCryptoTypes,
  QlpQuicSecretBuffer,
  QlpIQuicCryptoProvider,
  QlpHeaderProtection,
  QlpDefaultQuicCryptoProvider,
  SupportQuicAllocationCounter;

type
  /// <summary>
  /// Throughput of seal plus mask and of unmask plus open on short-header packets, through the
  /// forwarder and directly on IAead and ISampleMask, with the allocation calls per packet of
  /// each path; and, through the forwarder, the packets per second of unmask plus open on a
  /// valid packet and on the same packet with one bit of its tag flipped. An AEAD that reports
  /// a bad tag by raising and catching an exception spends most of the forged time on that; one
  /// that returns a status does not.
  /// </summary>
  TPacketProtectionBenchmark = class sealed(TObject)
  strict private
  const
    HeaderLength = 13;
    PnOffset = 9;
    SampleOffset = PnOffset + 4;
    TagLength = 16;
    BatchSize = 256;
    MeasureMillis = 400;
    Rounds = 5;
    CountedPackets = 64;
    AeadNames: array[TQuicAeadAlgorithm] of string = ('AES-128-GCM', 'AES-256-GCM',
      'ChaCha20-Poly1305');
    Sizes: array[0..1] of Int32 = (1200, 1452);
  type
    // one direction pair of one algorithm, on either path
    TPath = record
      SealKey, OpenKey: IQuicPacketKey;
      SealHeaderKey, OpenHeaderKey: IQuicHeaderKey;
      SealAead, OpenAead: IAead;
      SealMask, OpenMask: ISampleMask;
      Iv, Nonce, Mask, Master, Packet: TBytes;
      PacketSize: Int32;
      Direct: Boolean;
      // the master packet has a bad tag, and opening it must fail
      Forged: Boolean;
      // the last number sealed: a key refuses to seal twice under one nonce
      LastNumber: UInt64;
    end;
  strict private
    class procedure BuildNonce(var APath: TPath; ANumber: UInt64); static;
    class procedure WriteHeader(const APacket: TBytes; ANumber: UInt64); static;
    class procedure XorMask(const APacket, AMask: TBytes; APnLength: Int32); static;
    class procedure Protect(var APath: TPath; ANumber: UInt64); static;
    class procedure Unprotect(var APath: TPath; ANumber: UInt64); static;
    class function Prepare(const ACrypto: ICryptoProvider; AAead: TQuicAeadAlgorithm;
      APacketSize: Int32; ADirect: Boolean): TPath; static;
    class function MegabytesPerSecond(var APath: TPath; AOpen: Boolean): Double; static;
    class function AllocationsPerPacket(var APath: TPath; AOpen: Boolean): Double; static;
    class procedure RunForged(const ACrypto: ICryptoProvider); static;
    class procedure RunProvider(const AName: string; const ACrypto: ICryptoProvider); static;
  public
    class procedure Run; static;
  end;

implementation

resourcestring
  SOpenFailed = 'a benchmark packet did not open, or a forged one did';

{ TPacketProtectionBenchmark }

class procedure TPacketProtectionBenchmark.BuildNonce(var APath: TPath; ANumber: UInt64);
begin
  Move(APath.Iv[0], APath.Nonce[0], 12);
  TBinaryPrimitives.WriteUInt64BigEndian(APath.Nonce, 4,
    TBinaryPrimitives.ReadUInt64BigEndian(APath.Nonce, 4) xor ANumber);
end;

class procedure TPacketProtectionBenchmark.WriteHeader(const APacket: TBytes; ANumber: UInt64);
begin
  APacket[0] := $43;
  TBinaryPrimitives.WriteUInt32BigEndian(APacket, PnOffset, UInt32(ANumber));
end;

class procedure TPacketProtectionBenchmark.XorMask(const APacket, AMask: TBytes;
  APnLength: Int32);
var
  LI: Int32;
begin
  for LI := 0 to APnLength - 1 do
    APacket[PnOffset + LI] := APacket[PnOffset + LI] xor AMask[1 + LI];
end;

class procedure TPacketProtectionBenchmark.Protect(var APath: TPath; ANumber: UInt64);
var
  LPayload: Int32;
begin
  LPayload := APath.PacketSize - HeaderLength - TagLength;
  WriteHeader(APath.Packet, ANumber);
  if APath.Direct then
  begin
    BuildNonce(APath, ANumber);
    APath.SealAead.Seal(APath.Nonce, APath.Packet, 0, HeaderLength, APath.Packet, HeaderLength,
      LPayload, APath.Packet, HeaderLength);
    APath.SealMask.Compute(APath.Packet, SampleOffset, APath.Mask, 0, 5);
    APath.Packet[0] := APath.Packet[0] xor (APath.Mask[0] and $1F);
    XorMask(APath.Packet, APath.Mask, 4);
  end
  else
  begin
    APath.SealKey.Seal(ANumber, APath.Packet, 0, HeaderLength, LPayload);
    THeaderProtection.Protect(APath.SealHeaderKey, APath.Packet, 0, APath.PacketSize, PnOffset);
  end;
end;

class procedure TPacketProtectionBenchmark.Unprotect(var APath: TPath; ANumber: UInt64);
var
  LPnLength, LPlainLength: Int32;
  LOpened: Boolean;
begin
  // a fresh copy of the protected packet, on both paths alike
  Move(APath.Master[0], APath.Packet[0], APath.PacketSize);
  if APath.Direct then
  begin
    APath.OpenMask.Compute(APath.Packet, SampleOffset, APath.Mask, 0, 5);
    APath.Packet[0] := APath.Packet[0] xor (APath.Mask[0] and $1F);
    XorMask(APath.Packet, APath.Mask, (APath.Packet[0] and $03) + 1);
    BuildNonce(APath, ANumber);
    LOpened := APath.OpenAead.TryOpen(APath.Nonce, APath.Packet, 0, HeaderLength, APath.Packet,
      HeaderLength, APath.PacketSize - HeaderLength, APath.Packet, HeaderLength, LPlainLength);
  end
  else
  begin
    THeaderProtection.Unprotect(APath.OpenHeaderKey, APath.Packet, 0, APath.PacketSize,
      PnOffset, LPnLength);
    LOpened := APath.OpenKey.TryOpen(ANumber, APath.Packet, 0, HeaderLength,
      APath.PacketSize - HeaderLength, LPlainLength);
  end;
  if LOpened = APath.Forged then
    raise Exception.CreateRes(@SOpenFailed);
end;

class function TPacketProtectionBenchmark.Prepare(const ACrypto: ICryptoProvider;
  AAead: TQuicAeadAlgorithm; APacketSize: Int32; ADirect: Boolean): TPath;
var
  LProvider: IQuicCryptoProvider;
  LAead: TAeadAlgorithm;
  LMaskAlgorithm: TSampleMaskAlgorithm;
  LHeaderAlgorithm: TQuicHeaderProtectionAlgorithm;
  LKey, LHp: TBytes;
  LKeyLength, LI: Int32;
begin
  LKeyLength := 32;
  case AAead of
    TQuicAeadAlgorithm.Aes128Gcm:
      begin
        LAead := TAeadAlgorithm.AES_128_GCM;
        LMaskAlgorithm := TSampleMaskAlgorithm.AES_128;
        LHeaderAlgorithm := TQuicHeaderProtectionAlgorithm.Aes128;
        LKeyLength := 16;
      end;
    TQuicAeadAlgorithm.Aes256Gcm:
      begin
        LAead := TAeadAlgorithm.AES_256_GCM;
        LMaskAlgorithm := TSampleMaskAlgorithm.AES_256;
        LHeaderAlgorithm := TQuicHeaderProtectionAlgorithm.Aes256;
      end;
  else
    LAead := TAeadAlgorithm.CHACHA20_POLY1305;
    LMaskAlgorithm := TSampleMaskAlgorithm.CHACHA20;
    LHeaderAlgorithm := TQuicHeaderProtectionAlgorithm.ChaCha20;
  end;
  LKey := nil;
  SetLength(LKey, LKeyLength);
  LHp := nil;
  SetLength(LHp, LKeyLength);
  for LI := 0 to LKeyLength - 1 do
  begin
    LKey[LI] := Byte(LI + 1);
    LHp[LI] := Byte(LI + 101);
  end;
  Result.Direct := ADirect;
  Result.Forged := False;
  Result.PacketSize := APacketSize;
  Result.Iv := TBytes.Create(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
  SetLength(Result.Nonce, 12);
  SetLength(Result.Mask, 5);
  SetLength(Result.Packet, APacketSize);
  if ADirect then
  begin
    Result.SealAead := ACrypto.Primitives.CreateAead(LAead);
    Result.SealAead.Init(TSecretBuffer.From(LKey));
    Result.OpenAead := ACrypto.Primitives.CreateAead(LAead);
    Result.OpenAead.Init(TSecretBuffer.From(LKey));
    Result.SealMask := ACrypto.Primitives.CreateSampleMask(LMaskAlgorithm);
    Result.SealMask.Init(TSecretBuffer.From(LHp));
    Result.OpenMask := ACrypto.Primitives.CreateSampleMask(LMaskAlgorithm);
    Result.OpenMask.Init(TSecretBuffer.From(LHp));
  end
  else
  begin
    LProvider := TDefaultQuicCryptoProvider.Create(ACrypto) as IQuicCryptoProvider;
    Result.SealKey := LProvider.CreatePacketKey(AAead, TQuicSecretBuffer.From(LKey),
      TQuicSecretBuffer.From(Result.Iv));
    Result.OpenKey := LProvider.CreatePacketKey(AAead, TQuicSecretBuffer.From(LKey),
      TQuicSecretBuffer.From(Result.Iv));
    Result.SealHeaderKey := LProvider.CreateHeaderKey(LHeaderAlgorithm,
      TQuicSecretBuffer.From(LHp));
    Result.OpenHeaderKey := LProvider.CreateHeaderKey(LHeaderAlgorithm,
      TQuicSecretBuffer.From(LHp));
  end;
  // the packet the unprotect runs copy and open; its number is never sealed again
  Protect(Result, 1);
  Result.LastNumber := 1;
  Result.Master := Copy(Result.Packet);
end;

class function TPacketProtectionBenchmark.MegabytesPerSecond(var APath: TPath;
  AOpen: Boolean): Double;
var
  LStart, LElapsed: QWord;
  LPackets: UInt64;
  LI: Int32;
begin
  // one warm-up batch
  for LI := 1 to BatchSize do
    if AOpen then
      Unprotect(APath, 1)
    else
    begin
      Inc(APath.LastNumber);
      Protect(APath, APath.LastNumber);
    end;
  LPackets := 0;
  LStart := GetTickCount64;
  repeat
    for LI := 1 to BatchSize do
      if AOpen then
        Unprotect(APath, 1)
      else
      begin
        Inc(APath.LastNumber);
        Protect(APath, APath.LastNumber);
      end;
    Inc(LPackets, BatchSize);
    LElapsed := GetTickCount64 - LStart;
  until LElapsed >= MeasureMillis;
  Result := (LPackets * APath.PacketSize) / (LElapsed * 1000.0);
end;

class function TPacketProtectionBenchmark.AllocationsPerPacket(var APath: TPath;
  AOpen: Boolean): Double;
var
  LI: Int32;
begin
  // the throughput rounds have warmed this path up
  TSupportQuicAllocationCounter.Start;
  for LI := 1 to CountedPackets do
    if AOpen then
      Unprotect(APath, 1)
    else
    begin
      Inc(APath.LastNumber);
      Protect(APath, APath.LastNumber);
    end;
  Result := TSupportQuicAllocationCounter.Stop / CountedPackets;
end;

class procedure TPacketProtectionBenchmark.RunForged(const ACrypto: ICryptoProvider);
var
  LValid, LForged: TPath;
  LAead: TQuicAeadAlgorithm;
  LSize, LRound: Int32;
  LValidRate, LForgedRate, LRate: Double;
begin
  Writeln;
  Writeln(Format('%-18s %5s %13s %13s %13s %16s %16s', ['algorithm', 'bytes', 'valid pkt/s',
    'forged pkt/s', 'cost ratio', 'valid alloc/pkt', 'forged alloc/pkt']));
  for LAead := Low(TQuicAeadAlgorithm) to High(TQuicAeadAlgorithm) do
    for LSize := 0 to High(Sizes) do
    begin
      LValid := Prepare(ACrypto, LAead, Sizes[LSize], False);
      LForged := Prepare(ACrypto, LAead, Sizes[LSize], False);
      // a key that has opened a packet, as that of a live connection has
      Unprotect(LForged, 1);
      LForged.Forged := True;
      LForged.Master[Sizes[LSize] - 1] := LForged.Master[Sizes[LSize] - 1] xor 1;
      LValidRate := 0;
      LForgedRate := 0;
      for LRound := 1 to Rounds do
      begin
        LRate := MegabytesPerSecond(LValid, True);
        if LRate > LValidRate then
          LValidRate := LRate;
        LRate := MegabytesPerSecond(LForged, True);
        if LRate > LForgedRate then
          LForgedRate := LRate;
      end;
      // the time a forged packet takes, as a multiple of the time a valid one takes
      Writeln(Format('%-18s %5d %13.0f %13.0f %13.2f %16.2f %16.2f', [AeadNames[LAead],
        Sizes[LSize], LValidRate * 1000000 / Sizes[LSize],
        LForgedRate * 1000000 / Sizes[LSize], LValidRate / LForgedRate,
        AllocationsPerPacket(LValid, True), AllocationsPerPacket(LForged, True)]));
    end;
end;

class procedure TPacketProtectionBenchmark.RunProvider(const AName: string;
  const ACrypto: ICryptoProvider);
const
  Operations: array[Boolean] of string = ('seal+mask  ', 'unmask+open');
var
  LReport: ICryptoBackendReport;
  LForwarder, LDirect: TPath;
  LAead: TQuicAeadAlgorithm;
  LSize, LRound: Int32;
  LOpen: Boolean;
  LForwarderRate, LDirectRate, LRate: Double;
begin
  Writeln;
  Writeln('provider: ', AName, ' (hardware AES: ',
    BoolToStr(ACrypto.Primitives.HasHardwareAes, True), ')');
  if Supports(ACrypto, ICryptoBackendReport, LReport) then
    Writeln('backends: ', LReport.Describe);
  Writeln(Format('%-18s %5s %-11s %13s %13s %7s %14s %14s', ['algorithm', 'bytes', 'operation',
    'forwarder MB/s', 'direct MB/s', 'ratio', 'fwd alloc/pkt', 'dir alloc/pkt']));
  for LAead := Low(TQuicAeadAlgorithm) to High(TQuicAeadAlgorithm) do
    for LSize := 0 to High(Sizes) do
      for LOpen := False to True do
      begin
        LForwarder := Prepare(ACrypto, LAead, Sizes[LSize], False);
        LDirect := Prepare(ACrypto, LAead, Sizes[LSize], True);
        // interleaved rounds, the best of each kept: one window mostly measures the machine
        LForwarderRate := 0;
        LDirectRate := 0;
        for LRound := 1 to Rounds do
        begin
          LRate := MegabytesPerSecond(LForwarder, LOpen);
          if LRate > LForwarderRate then
            LForwarderRate := LRate;
          LRate := MegabytesPerSecond(LDirect, LOpen);
          if LRate > LDirectRate then
            LDirectRate := LRate;
        end;
        Writeln(Format('%-18s %5d %-11s %13.1f %13.1f %7.2f %14.2f %14.2f', [AeadNames[LAead],
          Sizes[LSize], Operations[LOpen], LForwarderRate, LDirectRate,
          LForwarderRate / LDirectRate, AllocationsPerPacket(LForwarder, LOpen),
          AllocationsPerPacket(LDirect, LOpen)]));
      end;
  RunForged(ACrypto);
end;

class procedure TPacketProtectionBenchmark.Run;
begin
  Writeln('QUIC packet protection: short header of ', HeaderLength,
    ' bytes, one thread, MB is 10^6 bytes of whole packets');
  Writeln('target: ', {$I %FPCTARGETCPU%}, '-', {$I %FPCTARGETOS%});
  Writeln('throughput: best of ', Rounds, ' rounds, forwarder and direct interleaved');
  RunProvider('portable', TDefaultCryptoProvider.Shared);
  if TOSCryptoProvider.HasNativeFacets then
    RunProvider('os (' + TOSCryptoProvider.PlatformName + ')',
      TOSCryptoProvider.Compose(TDefaultCryptoProvider.Shared));
end;

end.
