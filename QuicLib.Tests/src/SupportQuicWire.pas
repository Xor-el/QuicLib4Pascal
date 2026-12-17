{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicWire;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicVersions,
  QlpQuicPacketHeader,
  QlpCoalescedDatagram,
  QlpQuicFrame,
  QlpQuicFrameReader,
  QlpQuicReader,
  QlpPacketNumber,
  QlpIQuicCryptoProvider,
  QlpPacketKeyDerivation,
  QlpPacketizer,
  MockQuicCrypto,
  SupportQuicPair;

type
  /// <summary>One packet of a datagram sent under null crypto, which leaves it
  /// readable.</summary>
  TSupportQuicPacket = record
    PacketType: TQuicPacketType;
    FirstByte: Byte;
    FixedBit: Boolean;
    Version: UInt32;
    /// <summary>Where the packet starts in the datagram, and its length.</summary>
    Offset, Size: Int32;
    PacketNumber: UInt64;
    PnLength: Int32;
    Dcid, Scid, Token: TBytes;
    Frames: TArray<TQuicFrame>;
    /// <summary>The datagram, which the frame offsets index.</summary>
    Data: TBytes;
  end;

  /// <summary>Reads and builds packets under null crypto (TMockQuicCryptoProvider).</summary>
  TSupportQuicWire = class sealed(TObject)
  public
    /// <summary>The packets of ADatagram, sent to ATowards.</summary>
    class function Parse(const ADatagram: TBytes;
      ATowards: TQuicSide): TArray<TSupportQuicPacket>; overload; static;
    /// <summary>The same, for a side whose connection IDs are ACidLength bytes long.</summary>
    class function Parse(const ADatagram: TBytes; ATowards: TQuicSide;
      ACidLength: Int32): TArray<TSupportQuicPacket>; overload; static;
    /// <summary>The first frame of AKind in a packet of AType; False when there is
    /// none.</summary>
    class function TryFind(const APackets: TArray<TSupportQuicPacket>; AType: TQuicPacketType;
      AKind: TQuicFrameKind; out AFrame: TQuicFrame): Boolean; static;
    class function Has(const APacket: TSupportQuicPacket; AKind: TQuicFrameKind): Boolean;
      static;
    /// <summary>
    /// A datagram to ATowards holding one packet of AType numbered ANumber with the frames
    /// AFrames, whose data is in AData, padded to APadTo bytes.
    /// </summary>
    class function Forge(ATowards: TQuicSide; AType: TQuicPacketType; ANumber: UInt64;
      const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32): TBytes; overload;
      static;
    /// <summary>The same, with AToken in an Initial packet.</summary>
    class function Forge(ATowards: TQuicSide; AType: TQuicPacketType; ANumber: UInt64;
      const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32;
      const AToken: TBytes): TBytes; overload; static;
    /// <summary>The same, with the header of AVersion.</summary>
    class function Forge(ATowards: TQuicSide; AType: TQuicPacketType; ANumber: UInt64;
      const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32;
      const AToken: TBytes; AVersion: UInt32): TBytes; overload; static;
    /// <summary>The same, sent to the connection ID ADcid instead of the first one of
    /// ATowards.</summary>
    class function ForgeTo(ATowards: TQuicSide; const ADcid: TBytes; AType: TQuicPacketType;
      ANumber: UInt64; const AFrames: TArray<TQuicFrame>; const AData: TBytes;
      APadTo: Int32): TBytes; overload; static;
    class function ForgeTo(ATowards: TQuicSide; const ADcid: TBytes; AType: TQuicPacketType;
      ANumber: UInt64; const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32;
      const AToken: TBytes; AVersion: UInt32): TBytes; overload; static;
    class function Frame(AKind: TQuicFrameKind): TQuicFrame; static;
    class function Cid(ASide: TQuicSide): TBytes; static;
    /// <summary>The 8 bytes of a PATH_CHALLENGE or PATH_RESPONSE that hold AValue, big
    /// endian.</summary>
    class function PathData(AValue: UInt64): TBytes; static;
  end;

implementation

{ TSupportQuicWire }

class function TSupportQuicWire.Cid(ASide: TQuicSide): TBytes;
begin
  Result := nil;
  SetLength(Result, 8);
  if ASide = TQuicSide.Client then
    Move(TSupportQuicPair.ClientCid[0], Result[0], 8)
  else
    Move(TSupportQuicPair.ServerCid[0], Result[0], 8);
end;

class function TSupportQuicWire.PathData(AValue: UInt64): TBytes;
var
  LI: Int32;
begin
  Result := nil;
  SetLength(Result, 8);
  for LI := 0 to 7 do
    Result[LI] := Byte(AValue shr (8 * (7 - LI)));
end;

class function TSupportQuicWire.Parse(const ADatagram: TBytes;
  ATowards: TQuicSide): TArray<TSupportQuicPacket>;
begin
  Result := Parse(ADatagram, ATowards, System.Length(Cid(ATowards)));
end;

class function TSupportQuicWire.Parse(const ADatagram: TBytes; ATowards: TQuicSide;
  ACidLength: Int32): TArray<TSupportQuicPacket>;
var
  LWalk: TCoalescedDatagram;
  LHeader: TQuicPacketHeader;
  LPacket: TSupportQuicPacket;
  LReader: TQuicFrameReader;
  LFrame: TQuicFrame;
  LError: UInt64;
  LPayload, LLength: Int32;
  LPnReader: TQuicReader;
  LTruncated: UInt32;
begin
  Result := nil;
  LWalk := TCoalescedDatagram.Create(ADatagram, 0, System.Length(ADatagram),
    ACidLength);
  while LWalk.TryNext(LHeader) do
  begin
    LPacket := Default(TSupportQuicPacket);
    LPacket.Data := ADatagram;
    LPacket.FirstByte := ADatagram[LHeader.PacketOffset];
    LPacket.FixedBit := LHeader.FixedBit;
    LPacket.PacketType := LHeader.PacketType;
    LPacket.Version := LHeader.Version;
    LPacket.Offset := LHeader.PacketOffset;
    LPacket.Size := LHeader.PacketLength;
    LPacket.Dcid := System.Copy(ADatagram, LHeader.DcidOffset, LHeader.DcidLength);
    LPacket.Scid := System.Copy(ADatagram, LHeader.ScidOffset, LHeader.ScidLength);
    LPacket.Token := System.Copy(ADatagram, LHeader.TokenOffset, LHeader.TokenLength);
    if LHeader.PnOffset > 0 then
    begin
      LPacket.PnLength := (LPacket.FirstByte and 3) + 1;
      LPnReader := TQuicReader.Create(ADatagram, LHeader.PnOffset, LPacket.PnLength);
      TPacketNumber.TryRead(LPnReader, LPacket.PnLength, LTruncated);
      LPacket.PacketNumber := LTruncated;
      LPayload := LHeader.PnOffset + LPacket.PnLength;
      LLength := LHeader.PacketOffset + LHeader.PacketLength - LPayload -
        TMockQuicCryptoProvider.TagLength;
      LReader := TQuicFrameReader.Create(ADatagram, LPayload, LLength, LHeader.PacketType);
      while LReader.TryNext(LFrame, LError) do
      begin
        SetLength(LPacket.Frames, System.Length(LPacket.Frames) + 1);
        LPacket.Frames[High(LPacket.Frames)] := LFrame;
      end;
    end;
    SetLength(Result, System.Length(Result) + 1);
    Result[High(Result)] := LPacket;
  end;
end;

class function TSupportQuicWire.Has(const APacket: TSupportQuicPacket;
  AKind: TQuicFrameKind): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to System.Length(APacket.Frames) - 1 do
    if APacket.Frames[LI].Kind = AKind then
      Exit(True);
end;

class function TSupportQuicWire.TryFind(const APackets: TArray<TSupportQuicPacket>;
  AType: TQuicPacketType; AKind: TQuicFrameKind; out AFrame: TQuicFrame): Boolean;
var
  LI, LJ: Int32;
begin
  AFrame := Default(TQuicFrame);
  Result := False;
  for LI := 0 to System.Length(APackets) - 1 do
    if APackets[LI].PacketType = AType then
      for LJ := 0 to System.Length(APackets[LI].Frames) - 1 do
        if APackets[LI].Frames[LJ].Kind = AKind then
        begin
          AFrame := APackets[LI].Frames[LJ];
          Exit(True);
        end;
end;

class function TSupportQuicWire.Frame(AKind: TQuicFrameKind): TQuicFrame;
begin
  Result := Default(TQuicFrame);
  Result.Kind := AKind;
end;

class function TSupportQuicWire.Forge(ATowards: TQuicSide; AType: TQuicPacketType;
  ANumber: UInt64; const AFrames: TArray<TQuicFrame>; const AData: TBytes;
  APadTo: Int32): TBytes;
begin
  Result := Forge(ATowards, AType, ANumber, AFrames, AData, APadTo, nil);
end;

class function TSupportQuicWire.Forge(ATowards: TQuicSide; AType: TQuicPacketType;
  ANumber: UInt64; const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32;
  const AToken: TBytes): TBytes;
begin
  Result := Forge(ATowards, AType, ANumber, AFrames, AData, APadTo, AToken, TQuicVersions.V1);
end;

class function TSupportQuicWire.Forge(ATowards: TQuicSide; AType: TQuicPacketType;
  ANumber: UInt64; const AFrames: TArray<TQuicFrame>; const AData: TBytes; APadTo: Int32;
  const AToken: TBytes; AVersion: UInt32): TBytes;
begin
  Result := ForgeTo(ATowards, nil, AType, ANumber, AFrames, AData, APadTo, AToken, AVersion);
end;

class function TSupportQuicWire.ForgeTo(ATowards: TQuicSide; const ADcid: TBytes;
  AType: TQuicPacketType; ANumber: UInt64; const AFrames: TArray<TQuicFrame>;
  const AData: TBytes; APadTo: Int32): TBytes;
begin
  Result := ForgeTo(ATowards, ADcid, AType, ANumber, AFrames, AData, APadTo, nil,
    TQuicVersions.V1);
end;

class function TSupportQuicWire.ForgeTo(ATowards: TQuicSide; const ADcid: TBytes;
  AType: TQuicPacketType; ANumber: UInt64; const AFrames: TArray<TQuicFrame>;
  const AData: TBytes; APadTo: Int32; const AToken: TBytes; AVersion: UInt32): TBytes;
var
  LProvider: IQuicCryptoProvider;
  LParameters: TPacketParameters;
  LPacketizer: TPacketizer;
  LBuffer: TBytes;
  LI: Int32;
  LPadded: Boolean;
  LPacketKey: IQuicPacketKey;
  LHeaderKey: IQuicHeaderKey;
  LDcid: TBytes;
  LFrom: TQuicSide;
begin
  LProvider := TMockQuicCryptoProvider.Create as IQuicCryptoProvider;
  LDcid := Cid(ATowards);
  LFrom := ATowards.Peer;
  TPacketKeyDerivation.InitialKeys(LProvider, TQuicVersions.V1, LDcid, LFrom,
    TQuicKeyDirection.Write, LPacketKey, LHeaderKey);
  LParameters := Default(TPacketParameters);
  LParameters.PacketType := AType;
  LParameters.Version := AVersion;
  LParameters.Dcid := LDcid;
  if ADcid <> nil then
    LParameters.Dcid := ADcid;
  LParameters.Scid := Cid(LFrom);
  LParameters.Token := AToken;
  LParameters.PacketKey := LPacketKey;
  LParameters.HeaderKey := LHeaderKey;
  LParameters.PacketNumber := ANumber;
  LParameters.PacketNumberLength := 4;
  LParameters.QuicBit := True;
  LBuffer := nil;
  SetLength(LBuffer, 8192);
  LPacketizer := TPacketizer.Create;
  try
    LPacketizer.BeginDatagram(LBuffer, 0, System.Length(LBuffer));
    LPacketizer.BeginPacket(LParameters);
    for LI := 0 to System.Length(AFrames) - 1 do
      if not LPacketizer.TryWriteFrame(AData, AFrames[LI]) then
        raise EArgumentException.Create('the frames do not fit');
    LPacketizer.FinishPacket(APadTo, LPadded);
    Result := System.Copy(LBuffer, 0, LPacketizer.DatagramLength);
  finally
    LPacketizer.Free;
  end;
end;

end.
