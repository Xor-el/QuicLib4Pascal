{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpCoalescedDatagram;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicExceptions,
  QlpQuicPacketHeader;

type
  /// <summary>
  /// Walks the packets coalesced into one datagram (RFC 9000 12.2). A packet that cannot be
  /// parsed ends the walk, as where the next one starts is unknown; a packet whose Destination
  /// Connection ID differs from the first one's is skipped. Pass it by var.
  /// </summary>
  TCoalescedDatagram = record
  strict private
  var
    FData: TBytes;
    FPosition, FLimit, FShortHeaderCidLength: Int32;
    FFirstDcidOffset, FFirstDcidLength: Int32;
    FHasFirstDcid: Boolean;
    function SameDcidAsFirst(const AHeader: TQuicPacketHeader): Boolean;
  public
    /// <summary>The datagram is AData[AOffset .. AOffset + ALength).</summary>
    class function Create(const AData: TBytes; AOffset, ALength,
      AShortHeaderCidLength: Int32): TCoalescedDatagram; static;
    /// <summary>The next packet's header. False when the datagram is done.</summary>
    function TryNext(out AHeader: TQuicPacketHeader): Boolean;
  end;

implementation

resourcestring
  SInvalidDatagram = 'invalid datagram span';

{ TCoalescedDatagram }

class function TCoalescedDatagram.Create(const AData: TBytes; AOffset, ALength,
  AShortHeaderCidLength: Int32): TCoalescedDatagram;
begin
  if (AOffset < 0) or (ALength < 0) or (Int64(AOffset) + ALength > System.Length(AData)) then
    raise EQuicArgumentException.CreateRes(@SInvalidDatagram);
  Result.FData := AData;
  Result.FPosition := AOffset;
  Result.FLimit := AOffset + ALength;
  Result.FShortHeaderCidLength := AShortHeaderCidLength;
  Result.FFirstDcidOffset := 0;
  Result.FFirstDcidLength := 0;
  Result.FHasFirstDcid := False;
end;

function TCoalescedDatagram.SameDcidAsFirst(const AHeader: TQuicPacketHeader): Boolean;
begin
  Result := (AHeader.DcidLength = FFirstDcidLength) and ((FFirstDcidLength = 0) or
    CompareMem(@FData[AHeader.DcidOffset], @FData[FFirstDcidOffset], FFirstDcidLength));
end;

function TCoalescedDatagram.TryNext(out AHeader: TQuicPacketHeader): Boolean;
begin
  while FPosition < FLimit do
  begin
    if not TQuicPacketHeader.TryParse(FData, FPosition, FLimit - FPosition,
      FShortHeaderCidLength, AHeader) then
    begin
      FPosition := FLimit;
      Break;
    end;
    Inc(FPosition, AHeader.PacketLength);
    if not FHasFirstDcid then
    begin
      FHasFirstDcid := True;
      FFirstDcidOffset := AHeader.DcidOffset;
      FFirstDcidLength := AHeader.DcidLength;
      Exit(True);
    end;
    if SameDcidAsFirst(AHeader) then
      Exit(True);
  end;
  AHeader := Default(TQuicPacketHeader);
  Result := False;
end;

end.
