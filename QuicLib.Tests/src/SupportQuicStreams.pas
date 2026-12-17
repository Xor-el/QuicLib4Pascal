{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicStreams;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
  QlpQuicCommonTypes,
  QlpQuicTransportErrorCodes,
  QlpQuicFrame,
  QlpQuicTransportParameters,
  QlpQuicConnectionTypes,
  QlpIQuicConfig,
  QlpQuicConfigBuilders,
  QlpStreamTypes,
  QlpStreamManager;

type
  /// <summary>A frame one side sent, with its own copy of the data.</summary>
  TSupportQuicStreamFrame = record
    Frame: TQuicFrame;
    Data: TBytes;
    Sent: TStreamSent;
  end;

  /// <summary>
  /// The stream managers of a client and a server, each with the other's limits, and the frames
  /// carried between them by hand.
  /// </summary>
  TSupportQuicStreams = class(TObject)
  strict private
  var
    FManagers: array[TQuicSide] of TStreamManager;
    FEvents: array[TQuicSide] of TList<TQuicConnectionEvent>;
    class function ParametersOf(
      const AConfig: IQuicTransportConfig): TQuicTransportParameters; static;
  public
    constructor Create(const AClient, AServer: IQuicTransportConfig);
    destructor Destroy; override;
    /// <summary>A transport configuration with these windows and limits, 100 streams of each
    /// direction unless given, and the default send buffer unless ASendBuffer is not
    /// 0.</summary>
    class function Config(AConnectionWindow, AStreamWindow: UInt64;
      AStreams: UInt64 = 100; ASendBuffer: UInt64 = 0): IQuicTransportConfig; static;
    class function Frame(AKind: TQuicFrameKind; AStreamId: UInt64): TQuicFrame; static;
    /// <summary>Tells ASide that its peer's initial stream windows are these, which are told
    /// apart by who opened the stream, as the parameters of RFC 9000 18.2 are.</summary>
    procedure SetPeerWindows(ASide: TQuicSide; ABidiLocal, ABidiRemote, AUni: UInt64);
    function Manager(ASide: TQuicSide): TStreamManager;
    /// <summary>Every frame ASide has to send, at most ARoom bytes each.</summary>
    function Take(ASide: TQuicSide; ARoom: Int32 = 1100): TArray<TSupportQuicStreamFrame>;
    /// <summary>Hands the frame sent by AFrom to its peer; returns the peer's
    /// verdict.</summary>
    function Deliver(AFrom: TQuicSide; const AFrame: TSupportQuicStreamFrame): UInt64;
    /// <summary>Delivers and acknowledges until neither side has anything to send. Raises on a
    /// verdict other than NoError.</summary>
    procedure Exchange;
    /// <summary>Takes the events of ASide.</summary>
    function Events(ASide: TQuicSide): TList<TQuicConnectionEvent>;
    function CountOf(ASide: TQuicSide; AKind: TQuicConnectionEventKind): Int32;
    /// <summary>The first event of AKind; raises when there is none.</summary>
    function Event(ASide: TQuicSide; AKind: TQuicConnectionEventKind): TQuicConnectionEvent;
    /// <summary>Reads everything the stream has now.</summary>
    function ReadAll(ASide: TQuicSide; AId: UInt64; out AFinished: Boolean): TBytes;
    class function CountKind(const AFrames: TArray<TSupportQuicStreamFrame>;
      AKind: TQuicFrameKind): Int32; static;
    /// <summary>The first frame of AKind; raises when there is none.</summary>
    class function Find(const AFrames: TArray<TSupportQuicStreamFrame>;
      AKind: TQuicFrameKind): TSupportQuicStreamFrame; static;
  end;

implementation

resourcestring
  SVerdict = 'the peer refused a frame with %d';
  SNoSuchThing = 'there is no such frame or event';
  SRunaway = 'the managers keep sending';

{ TSupportQuicStreams }

class function TSupportQuicStreams.Config(AConnectionWindow, AStreamWindow: UInt64;
  AStreams: UInt64; ASendBuffer: UInt64): IQuicTransportConfig;
var
  LBuilder: IQuicTransportConfigBuilder;
begin
  LBuilder := TQuicTransportConfigBuilder.Create as IQuicTransportConfigBuilder;
  LBuilder.WithConnectionWindow(AConnectionWindow).WithStreamWindow(AStreamWindow)
    .WithMaxStreamsBidi(AStreams).WithMaxStreamsUni(AStreams);
  if ASendBuffer > 0 then
    LBuilder.WithSendBufferLimit(ASendBuffer);
  Result := LBuilder.Build;
end;

class function TSupportQuicStreams.ParametersOf(
  const AConfig: IQuicTransportConfig): TQuicTransportParameters;
begin
  Result := TQuicTransportParameters.CreateDefault;
  Result.HasInitialMaxData := True;
  Result.InitialMaxData := AConfig.ConnectionWindow;
  Result.HasInitialMaxStreamDataBidiLocal := True;
  Result.InitialMaxStreamDataBidiLocal := AConfig.StreamWindow;
  Result.HasInitialMaxStreamDataBidiRemote := True;
  Result.InitialMaxStreamDataBidiRemote := AConfig.StreamWindow;
  Result.HasInitialMaxStreamDataUni := True;
  Result.InitialMaxStreamDataUni := AConfig.StreamWindow;
  Result.HasInitialMaxStreamsBidi := True;
  Result.InitialMaxStreamsBidi := AConfig.MaxStreamsBidi;
  Result.HasInitialMaxStreamsUni := True;
  Result.InitialMaxStreamsUni := AConfig.MaxStreamsUni;
end;

constructor TSupportQuicStreams.Create(const AClient, AServer: IQuicTransportConfig);
var
  LSide: TQuicSide;
begin
  inherited Create;
  // fixed salts, so that a run repeats
  FManagers[TQuicSide.Client] := TStreamManager.Create(TQuicSide.Client, AClient,
    UInt64($0123456789ABCDEF));
  FManagers[TQuicSide.Server] := TStreamManager.Create(TQuicSide.Server, AServer,
    UInt64($7EDCBA9876543210));
  FManagers[TQuicSide.Client].SetPeerLimits(ParametersOf(AServer));
  FManagers[TQuicSide.Server].SetPeerLimits(ParametersOf(AClient));
  for LSide := Low(TQuicSide) to High(TQuicSide) do
    FEvents[LSide] := TList<TQuicConnectionEvent>.Create;
end;

destructor TSupportQuicStreams.Destroy;
var
  LSide: TQuicSide;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    FEvents[LSide].Free;
    FManagers[LSide].Free;
  end;
  inherited Destroy;
end;

procedure TSupportQuicStreams.SetPeerWindows(ASide: TQuicSide; ABidiLocal, ABidiRemote,
  AUni: UInt64);
var
  LParameters: TQuicTransportParameters;
begin
  LParameters := TQuicTransportParameters.CreateDefault;
  LParameters.HasInitialMaxData := True;
  LParameters.InitialMaxData := High(UInt64) shr 4;
  LParameters.HasInitialMaxStreamDataBidiLocal := True;
  LParameters.InitialMaxStreamDataBidiLocal := ABidiLocal;
  LParameters.HasInitialMaxStreamDataBidiRemote := True;
  LParameters.InitialMaxStreamDataBidiRemote := ABidiRemote;
  LParameters.HasInitialMaxStreamDataUni := True;
  LParameters.InitialMaxStreamDataUni := AUni;
  LParameters.HasInitialMaxStreamsBidi := True;
  LParameters.InitialMaxStreamsBidi := 100;
  LParameters.HasInitialMaxStreamsUni := True;
  LParameters.InitialMaxStreamsUni := 100;
  FManagers[ASide].SetPeerLimits(LParameters);
end;

class function TSupportQuicStreams.Frame(AKind: TQuicFrameKind;
  AStreamId: UInt64): TQuicFrame;
begin
  Result := Default(TQuicFrame);
  Result.Kind := AKind;
  Result.StreamId := AStreamId;
end;

function TSupportQuicStreams.Manager(ASide: TQuicSide): TStreamManager;
begin
  Result := FManagers[ASide];
end;

function TSupportQuicStreams.Take(ASide: TQuicSide;
  ARoom: Int32): TArray<TSupportQuicStreamFrame>;
var
  LNext: TSupportQuicStreamFrame;
  LData: TBytes;
  LCount: Int32;
begin
  Result := nil;
  LCount := 0;
  while FManagers[ASide].TryNextFrame(ARoom, LNext.Frame, LData, LNext.Sent) do
  begin
    LNext.Data := nil;
    if LNext.Frame.Kind = TQuicFrameKind.Stream then
    begin
      LNext.Data := System.Copy(LData, LNext.Frame.DataOffset, LNext.Frame.DataLength);
      LNext.Frame.DataOffset := 0;
    end;
    SetLength(Result, LCount + 1);
    Result[LCount] := LNext;
    Inc(LCount);
    if LCount > 20000 then
      raise EInvalidOpException.CreateRes(@SRunaway);
  end;
end;

function TSupportQuicStreams.Deliver(AFrom: TQuicSide;
  const AFrame: TSupportQuicStreamFrame): UInt64;
begin
  Result := FManagers[AFrom.Peer].Receive(AFrame.Data, AFrame.Frame);
end;

procedure TSupportQuicStreams.Exchange;
var
  LSide: TQuicSide;
  LFrames: TArray<TSupportQuicStreamFrame>;
  LI, LRounds: Int32;
  LVerdict: UInt64;
  LAny: Boolean;
begin
  LRounds := 0;
  repeat
    LAny := False;
    for LSide := Low(TQuicSide) to High(TQuicSide) do
    begin
      LFrames := Take(LSide);
      for LI := 0 to System.Length(LFrames) - 1 do
      begin
        LAny := True;
        LVerdict := Deliver(LSide, LFrames[LI]);
        if LVerdict <> TQuicTransportErrorCodes.NoError then
          raise EInvalidOpException.CreateResFmt(@SVerdict, [Int64(LVerdict)]);
        FManagers[LSide].OnAcked(LFrames[LI].Sent);
      end;
    end;
    Inc(LRounds);
    if LRounds > 10000 then
      raise EInvalidOpException.CreateRes(@SRunaway);
  until not LAny;
end;

function TSupportQuicStreams.Events(ASide: TQuicSide): TList<TQuicConnectionEvent>;
var
  LEvent: TQuicConnectionEvent;
begin
  LEvent := Default(TQuicConnectionEvent);
  while FManagers[ASide].TryNextEvent(LEvent) do
  begin
    FEvents[ASide].Add(LEvent);
    LEvent := Default(TQuicConnectionEvent);
  end;
  Result := FEvents[ASide];
end;

function TSupportQuicStreams.CountOf(ASide: TQuicSide;
  AKind: TQuicConnectionEventKind): Int32;
var
  LI: Int32;
  LEvents: TList<TQuicConnectionEvent>;
begin
  LEvents := Events(ASide);
  Result := 0;
  for LI := 0 to LEvents.Count - 1 do
    if LEvents[LI].Kind = AKind then
      Inc(Result);
end;

function TSupportQuicStreams.Event(ASide: TQuicSide;
  AKind: TQuicConnectionEventKind): TQuicConnectionEvent;
var
  LI: Int32;
  LEvents: TList<TQuicConnectionEvent>;
begin
  LEvents := Events(ASide);
  for LI := 0 to LEvents.Count - 1 do
    if LEvents[LI].Kind = AKind then
      Exit(LEvents[LI]);
  raise EInvalidOpException.CreateRes(@SNoSuchThing);
end;

function TSupportQuicStreams.ReadAll(ASide: TQuicSide; AId: UInt64;
  out AFinished: Boolean): TBytes;
var
  LBuffer: TBytes;
  LRead, LTotal: Int32;
begin
  SetLength(LBuffer, 4096);
  Result := nil;
  LTotal := 0;
  repeat
    LRead := FManagers[ASide].Read(AId, LBuffer, 0, System.Length(LBuffer), AFinished);
    if LRead > 0 then
    begin
      SetLength(Result, LTotal + LRead);
      Move(LBuffer[0], Result[LTotal], LRead);
      Inc(LTotal, LRead);
    end;
  until (LRead = 0) or AFinished;
end;

class function TSupportQuicStreams.CountKind(const AFrames: TArray<TSupportQuicStreamFrame>;
  AKind: TQuicFrameKind): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to System.Length(AFrames) - 1 do
    if AFrames[LI].Frame.Kind = AKind then
      Inc(Result);
end;

class function TSupportQuicStreams.Find(const AFrames: TArray<TSupportQuicStreamFrame>;
  AKind: TQuicFrameKind): TSupportQuicStreamFrame;
var
  LI: Int32;
begin
  for LI := 0 to System.Length(AFrames) - 1 do
    if AFrames[LI].Frame.Kind = AKind then
      Exit(AFrames[LI]);
  raise EInvalidOpException.CreateRes(@SNoSuchThing);
end;

end.
