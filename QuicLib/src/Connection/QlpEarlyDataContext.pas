{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpEarlyDataContext;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicReader,
  QlpQuicWriter,
  QlpIQuicSecretBuffer,
  QlpQuicSecretBuffer,
  QlpQuicCryptoTypes,
  QlpIQuicCryptoProvider,
  QlpQuicTransportParameters;

type
  /// <summary>
  /// What 0-RTT depends on (RFC 9000 7.4.1, RFC 9001 4.6): the server's transport parameters a
  /// client remembers, and the application's settings that go with them.
  /// </summary>
  TEarlyDataContext = class sealed(TObject)
  strict private const
    // the remembered values
    ValueCount = 11;
  public
    /// <summary>
    /// The remembered values of AParameters as variable-length integers: initial_max_data, the
    /// three stream data limits, the two stream counts, active_connection_id_limit,
    /// max_datagram_frame_size, max_idle_timeout, max_udp_payload_size and
    /// disable_active_migration, an absent one by its default; then AApplication, prefixed with
    /// its length.
    /// </summary>
    class function Encode(const AParameters: TQuicTransportParameters;
      const AApplication: TBytes): TBytes; static;
    /// <summary>Reads what Encode wrote; False for anything else.</summary>
    class function TryDecode(const AData: TBytes; out AParameters: TQuicTransportParameters;
      out AApplication: TBytes): Boolean; static;
    /// <summary>The 32 bytes a server binds 0-RTT to: a SHA-256 digest, by HKDF-Extract, of its
    /// remembered values and AApplication, which may be of any size.</summary>
    class function Build(const ACrypto: IQuicCryptoProvider;
      const AParameters: TQuicTransportParameters; const AApplication: TBytes): TBytes; static;
    /// <summary>
    /// Whether ACurrent allows less than ARemembered in a limit a client's 0-RTT may have
    /// relied on: those of RFC 9000 7.4.1 and max_datagram_frame_size (RFC 9221 3).
    /// </summary>
    class function ReducesLimit(const ARemembered,
      ACurrent: TQuicTransportParameters): Boolean; static;
  end;

implementation

resourcestring
  SNilArgument = 'a nil argument';

const
  // the salt of the digest, public
  ContextSalt = 'quic early data context';

{ TEarlyDataContext }

class function TEarlyDataContext.Encode(const AParameters: TQuicTransportParameters;
  const AApplication: TBytes): TBytes;
var
  LValues: TArray<UInt64>;
  LWriter: TQuicWriter;
  LI: Int32;
begin
  // the order is part of the digest a server binds 0-RTT to
  LValues := TArray<UInt64>.Create(AParameters.InitialMaxData,
    AParameters.InitialMaxStreamDataBidiLocal, AParameters.InitialMaxStreamDataBidiRemote,
    AParameters.InitialMaxStreamDataUni, AParameters.InitialMaxStreamsBidi,
    AParameters.InitialMaxStreamsUni, AParameters.ActiveConnectionIdLimit,
    AParameters.MaxDatagramFrameSize, AParameters.MaxIdleTimeout, AParameters.MaxUdpPayloadSize,
    Ord(AParameters.HasDisableActiveMigration));
  Result := nil;
  // each integer takes at most eight bytes
  SetLength(Result, (ValueCount + 1) * 8 + System.Length(AApplication));
  LWriter := TQuicWriter.Create(Result, 0, System.Length(Result));
  for LI := 0 to ValueCount - 1 do
    LWriter.TryWriteVarInt(LValues[LI]);
  LWriter.TryWriteVarInt(UInt64(System.Length(AApplication)));
  LWriter.TryWriteBytes(AApplication, 0, System.Length(AApplication));
  SetLength(Result, LWriter.Position);
end;

class function TEarlyDataContext.TryDecode(const AData: TBytes;
  out AParameters: TQuicTransportParameters; out AApplication: TBytes): Boolean;
var
  LValues: array[0..ValueCount - 1] of UInt64;
  LReader: TQuicReader;
  LLength: UInt64;
  LI, LOffset, LCount: Int32;
begin
  AParameters := TQuicTransportParameters.CreateDefault;
  AApplication := nil;
  LReader := TQuicReader.Create(AData, 0, System.Length(AData));
  for LI := 0 to ValueCount - 1 do
    if not LReader.TryReadVarInt(LValues[LI]) then
      Exit(False);
  if not (LReader.TryReadVarInt(LLength) and LReader.TryReadSpan(LLength, LOffset, LCount) and
    (LReader.Remaining = 0)) then
    Exit(False);
  AApplication := System.Copy(AData, LOffset, LCount);

  AParameters.HasInitialMaxData := True;
  AParameters.InitialMaxData := LValues[0];
  AParameters.HasInitialMaxStreamDataBidiLocal := True;
  AParameters.InitialMaxStreamDataBidiLocal := LValues[1];
  AParameters.HasInitialMaxStreamDataBidiRemote := True;
  AParameters.InitialMaxStreamDataBidiRemote := LValues[2];
  AParameters.HasInitialMaxStreamDataUni := True;
  AParameters.InitialMaxStreamDataUni := LValues[3];
  AParameters.HasInitialMaxStreamsBidi := True;
  AParameters.InitialMaxStreamsBidi := LValues[4];
  AParameters.HasInitialMaxStreamsUni := True;
  AParameters.InitialMaxStreamsUni := LValues[5];
  AParameters.HasActiveConnectionIdLimit := True;
  AParameters.ActiveConnectionIdLimit := LValues[6];
  AParameters.HasMaxDatagramFrameSize := LValues[7] > 0;
  AParameters.MaxDatagramFrameSize := LValues[7];
  AParameters.HasMaxIdleTimeout := LValues[8] > 0;
  AParameters.MaxIdleTimeout := LValues[8];
  AParameters.HasMaxUdpPayloadSize := True;
  AParameters.MaxUdpPayloadSize := LValues[9];
  AParameters.HasDisableActiveMigration := LValues[10] <> 0;
  Result := True;
end;

class function TEarlyDataContext.Build(const ACrypto: IQuicCryptoProvider;
  const AParameters: TQuicTransportParameters; const AApplication: TBytes): TBytes;
var
  LHkdf: IQuicHkdf;
  LSalt, LContent, LDigest: IQuicSecretBuffer;
  LLabel: string;
  LBytes: TBytes;
  LI: Int32;
begin
  if ACrypto = nil then
    raise EQuicArgumentException.CreateRes(@SNilArgument);
  LHkdf := ACrypto.CreateHkdf(TQuicHashAlgorithm.Sha256);
  LLabel := ContextSalt;
  LBytes := nil;
  SetLength(LBytes, System.Length(LLabel));
  for LI := 1 to System.Length(LLabel) do
    LBytes[LI - 1] := Byte(Ord(LLabel[LI]));
  LSalt := TQuicSecretBuffer.From(LBytes);
  LContent := TQuicSecretBuffer.From(Encode(AParameters, AApplication));
  LDigest := LHkdf.Extract(LSalt, LContent);
  Result := LDigest.ToBytes;
end;

class function TEarlyDataContext.ReducesLimit(const ARemembered,
  ACurrent: TQuicTransportParameters): Boolean;
begin
  Result := (ACurrent.InitialMaxData < ARemembered.InitialMaxData) or
    (ACurrent.InitialMaxStreamDataBidiLocal < ARemembered.InitialMaxStreamDataBidiLocal) or
    (ACurrent.InitialMaxStreamDataBidiRemote < ARemembered.InitialMaxStreamDataBidiRemote) or
    (ACurrent.InitialMaxStreamDataUni < ARemembered.InitialMaxStreamDataUni) or
    (ACurrent.InitialMaxStreamsBidi < ARemembered.InitialMaxStreamsBidi) or
    (ACurrent.InitialMaxStreamsUni < ARemembered.InitialMaxStreamsUni) or
    (ACurrent.ActiveConnectionIdLimit < ARemembered.ActiveConnectionIdLimit) or
    (ACurrent.MaxDatagramFrameSize < ARemembered.MaxDatagramFrameSize);
end;

end.
