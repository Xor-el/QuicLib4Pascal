{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicConnectSteps;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicHostLookup,
  QlpQuicNetTypes,
  QlpIQuicHostResolver,
  QlpQuicHostResolver;

type
  /// <summary>The steps of a connect by name; for the library's own use.</summary>
  TQuicConnectSteps = class sealed(TObject)
  public
    /// <summary>The addresses of AHost: Classify, then AResolver for a Name. False with AError
    /// for an Invalid text, a resolver's failure, and a resolver's True with no address of a
    /// family (NotFound). Addresses of port 0 take APort; those of no family are dropped. Not
    /// deduplicated, not ordered: see Interleave. Raises EQuicArgumentException for a nil
    /// AResolver.</summary>
    class function TryResolve(const AHost: string; APort: UInt16; ATimeoutMs: Int32;
      const AResolver: IQuicHostResolver; out AAddresses: TArray<TQuicAddress>;
      out AError: TQuicResolveError): Boolean; static;
    /// <summary>AAddresses without duplicates (the equality of TQuicHostLookup.Append) and with
    /// the families alternating from that of the first (RFC 8305 4): the order within a family
    /// is kept. Addresses of no family are dropped.</summary>
    class function Interleave(const AAddresses: TArray<TQuicAddress>):
      TArray<TQuicAddress>; static;
    /// <summary>The addresses a socket of ALocalFamily can send to, in order, without
    /// duplicates. IPv4 socket: IPv4, and ::ffff:a.b.c.d unmapped; IPv6 dropped. IPv6 socket:
    /// IPv6 that is not mapped; with ADualStack also IPv4, as ::ffff:a.b.c.d, and mapped ones;
    /// without it IPv4 and mapped ones are dropped. A local family of None keeps every
    /// address.</summary>
    class function ForSocket(const AAddresses: TArray<TQuicAddress>;
      ALocalFamily: TQuicAddressFamily; ADualStack: Boolean): TArray<TQuicAddress>; static;
    /// <summary>Serial: the time in microseconds an attempt gets when ARemainingUs are left for
    /// ALeft candidates (at least 1): an even share, but at least
    /// TQuicConnectPolicy.SerialFloorMs while that much is left, else all of it. -1 (none) for
    /// ARemainingUs below 0 (no budget): each attempt then runs until it fails.</summary>
    class function SerialSliceUs(ARemainingUs: Int64; ALeft: Int32): Int64; static;
    /// <summary>True for a connection this side closed because it refused the server's
    /// certificate: TransportLocal with a crypto error (RFC 9001 4.8) of a certificate alert:
    /// bad_certificate (42), unsupported_certificate (43), certificate_revoked (44),
    /// certificate_expired (45), certificate_unknown (46), unknown_ca (48) and decrypt_error
    /// (51, a CertificateVerify that does not verify). Every attempt would meet the same
    /// certificate, so the whole connect ends.</summary>
    class function IsCertificateFailure(const AError: TQuicConnectionError): Boolean; static;
  end;

implementation

resourcestring
  SNilResolver = 'the host resolver is nil';

{ TQuicConnectSteps }

class function TQuicConnectSteps.TryResolve(const AHost: string; APort: UInt16;
  ATimeoutMs: Int32; const AResolver: IQuicHostResolver;
  out AAddresses: TArray<TQuicAddress>; out AError: TQuicResolveError): Boolean;
var
  LAnswer: TArray<TQuicAddress>;
  LI: Int32;
begin
  if AResolver = nil then
    raise EQuicArgumentException.CreateRes(@SNilResolver);
  AAddresses := nil;
  AError := TQuicResolveError.None;
  case TQuicHostNames.Classify(AHost, APort, LAnswer) of
    TQuicHostKind.Invalid:
      begin
        AError := TQuicResolveError.InvalidHost;
        Exit(False);
      end;
    TQuicHostKind.Name:
      begin
        if not AResolver.TryResolve(AHost, APort, ATimeoutMs, LAnswer, AError) then
        begin
          if AError = TQuicResolveError.None then
            AError := TQuicResolveError.Failed;
          Exit(False);
        end;
      end;
  end;
  for LI := 0 to System.Length(LAnswer) - 1 do
    if LAnswer[LI].Family <> TQuicAddressFamily.None then
    begin
      if LAnswer[LI].Port = 0 then
        LAnswer[LI].Port := APort;
      SetLength(AAddresses, System.Length(AAddresses) + 1);
      AAddresses[High(AAddresses)] := LAnswer[LI];
    end;
  Result := System.Length(AAddresses) > 0;
  if not Result then
    AError := TQuicResolveError.NotFound;
end;

class function TQuicConnectSteps.Interleave(const AAddresses: TArray<TQuicAddress>):
  TArray<TQuicAddress>;
var
  LUnique, LV4, LV6, LFirst, LSecond: TArray<TQuicAddress>;
  LI, LF, LS: Int32;
begin
  LUnique := nil;
  for LI := 0 to System.Length(AAddresses) - 1 do
    if AAddresses[LI].Family <> TQuicAddressFamily.None then
      TQuicHostLookup.Append(LUnique, AAddresses[LI]);
  LV4 := nil;
  LV6 := nil;
  for LI := 0 to System.Length(LUnique) - 1 do
    if LUnique[LI].Family = TQuicAddressFamily.IPv6 then
    begin
      SetLength(LV6, System.Length(LV6) + 1);
      LV6[High(LV6)] := LUnique[LI];
    end
    else
    begin
      SetLength(LV4, System.Length(LV4) + 1);
      LV4[High(LV4)] := LUnique[LI];
    end;
  if (System.Length(LUnique) > 0) and (LUnique[0].Family = TQuicAddressFamily.IPv6) then
  begin
    LFirst := LV6;
    LSecond := LV4;
  end
  else
  begin
    LFirst := LV4;
    LSecond := LV6;
  end;
  SetLength(Result, System.Length(LUnique));
  LF := 0;
  LS := 0;
  for LI := 0 to System.Length(Result) - 1 do
    if (LF < System.Length(LFirst)) and ((LF <= LS) or (LS >= System.Length(LSecond))) then
    begin
      Result[LI] := LFirst[LF];
      Inc(LF);
    end
    else
    begin
      Result[LI] := LSecond[LS];
      Inc(LS);
    end;
end;

class function TQuicConnectSteps.ForSocket(const AAddresses: TArray<TQuicAddress>;
  ALocalFamily: TQuicAddressFamily; ADualStack: Boolean): TArray<TQuicAddress>;
var
  LI: Int32;
  LAddress: TQuicAddress;
begin
  Result := nil;
  for LI := 0 to System.Length(AAddresses) - 1 do
  begin
    LAddress := AAddresses[LI];
    case ALocalFamily of
      TQuicAddressFamily.IPv4:
        begin
          if LAddress.Family = TQuicAddressFamily.IPv6 then
          begin
            if not AAddresses[LI].TryUnmapIpv4(LAddress) then
              Continue;
          end
          else if LAddress.Family <> TQuicAddressFamily.IPv4 then
            Continue;
        end;
      TQuicAddressFamily.IPv6:
        begin
          if LAddress.Family = TQuicAddressFamily.IPv4 then
          begin
            if not ADualStack then
              Continue;
            LAddress := AAddresses[LI].MapIpv4;
          end
          else if (LAddress.Family <> TQuicAddressFamily.IPv6) or
            (LAddress.IsIpv4Mapped and not ADualStack) then
            Continue;
        end;
    end;
    TQuicHostLookup.Append(Result, LAddress);
  end;
end;

class function TQuicConnectSteps.SerialSliceUs(ARemainingUs: Int64; ALeft: Int32): Int64;
const
  FloorUs = Int64(TQuicConnectPolicy.SerialFloorMs) * 1000;
begin
  if ARemainingUs < 0 then
    Exit(-1);
  Result := ARemainingUs div ALeft;
  if Result < FloorUs then
  begin
    if ARemainingUs < FloorUs then
      Result := ARemainingUs
    else
      Result := FloorUs;
  end;
end;

class function TQuicConnectSteps.IsCertificateFailure(
  const AError: TQuicConnectionError): Boolean;
var
  LAlert: UInt64;
begin
  Result := False;
  if (AError.Kind <> TQuicConnectionErrorKind.TransportLocal) or
    (AError.Code < TQuicTransportErrorCodes.CryptoErrorBase) then
    Exit;
  LAlert := AError.Code - TQuicTransportErrorCodes.CryptoErrorBase;
  Result := ((LAlert >= 42) and (LAlert <= 46)) or (LAlert = 48) or (LAlert = 51);
end;

end.
