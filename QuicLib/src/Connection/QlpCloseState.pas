{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpCloseState;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicTransportErrorCodes,
  QlpQuicCommonTypes,
  QlpQuicFrame,
  QlpQuicFrameTypes;

type
  /// <summary>
  /// The CONNECTION_CLOSE a closing connection sends (RFC 9000 10.2): once at first, then again
  /// after a growing number of datagrams from the peer. Single-threaded.
  /// </summary>
  TCloseState = class sealed(TObject)
  strict private
  var
    FApplication, FPending, FSilent: Boolean;
    FCode, FFrameType: UInt64;
    FReason: TBytes;
    FReceived, FThreshold: UInt64;
  public
    /// <summary>An application close with its code and reason, or a transport close, whose reason
    /// is not sent.</summary>
    procedure Start(AApplication: Boolean; ACode, AFrameType: UInt64; const AReason: TBytes);
    /// <summary>Sends the close once and answers nothing further.</summary>
    procedure Silence;
    /// <summary>Nothing more is to be sent.</summary>
    procedure Cancel;
    procedure OnSent;
    /// <summary>A datagram of the peer arrived while closing (RFC 9000 10.2.1).</summary>
    procedure OnDatagramReceived;
    /// <summary>
    /// The close frame for a packet of ASpace holding at most ARoom bytes, with its reason in
    /// AData. An application close in an Initial or Handshake packet becomes a transport close
    /// with APPLICATION_ERROR and no reason (RFC 9000 10.2.3).
    /// </summary>
    procedure GetFrame(ASpace: TQuicPacketSpace; ARoom: Int32; out AFrame: TQuicFrame;
      out AData: TBytes);
    property Pending: Boolean read FPending;
  end;

implementation

const
  // the type, the error code, the frame type and the reason length at their longest
  CloseOverhead = 1 + 8 + 8 + 8;

{ TCloseState }

procedure TCloseState.Start(AApplication: Boolean; ACode, AFrameType: UInt64;
  const AReason: TBytes);
begin
  FApplication := AApplication;
  FCode := ACode;
  FFrameType := AFrameType;
  FReason := System.Copy(AReason);
  FPending := True;
  FSilent := False;
  FReceived := 0;
  FThreshold := 1;
end;

procedure TCloseState.Silence;
begin
  FSilent := True;
end;

procedure TCloseState.Cancel;
begin
  FPending := False;
  FSilent := True;
end;

procedure TCloseState.OnSent;
begin
  FPending := False;
end;

procedure TCloseState.OnDatagramReceived;
begin
  if FSilent then
    Exit;
  Inc(FReceived);
  if FReceived < FThreshold then
    Exit;
  FReceived := 0;
  if FThreshold < (UInt64(1) shl 32) then
    FThreshold := 2 * FThreshold;
  FPending := True;
end;

procedure TCloseState.GetFrame(ASpace: TQuicPacketSpace; ARoom: Int32; out AFrame: TQuicFrame;
  out AData: TBytes);
var
  LLength, LBack: Int32;
begin
  AFrame := Default(TQuicFrame);
  AData := nil;
  AFrame.Kind := TQuicFrameKind.ConnectionClose;
  AFrame.IsApplication := FApplication and (ASpace = TQuicPacketSpace.ApplicationData);
  if FApplication and not AFrame.IsApplication then
  begin
    AFrame.ErrorCode := TQuicTransportErrorCodes.ApplicationError;
    Exit;
  end;
  AFrame.ErrorCode := FCode;
  if not FApplication then
  begin
    AFrame.CausingFrameType := FFrameType;
    Exit;
  end;
  // a long reason is cut to what the packet takes, before the character the cut would split:
  // a UTF-8 sequence is four bytes at most, so a continuation byte (10xxxxxx) is the first of
  // those left out for at most three bytes back (RFC 9000 19.19, RFC 3629)
  LLength := System.Length(FReason);
  if LLength > ARoom - CloseOverhead then
  begin
    LLength := ARoom - CloseOverhead;
    LBack := 0;
    while (LLength > 0) and (LBack < 3) and ((FReason[LLength] and $C0) = $80) do
    begin
      Dec(LLength);
      Inc(LBack);
    end;
  end;
  if LLength < 0 then
    LLength := 0;
  AData := System.Copy(FReason, 0, LLength);
  AFrame.DataLength := LLength;
end;

end.
