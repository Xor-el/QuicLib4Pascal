{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit SupportQuicLinkSimulator;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}
{$SCOPEDENUMS ON}

uses
  SysUtils,
  Generics.Collections,
  QlpQuicCommonTypes;

type
  /// <summary>A datagram on its way. Towards is the side that receives it.</summary>
  TSupportQuicDatagram = record
    Towards: TQuicSide;
    /// <summary>The address the sender's datagram appears to come from.</summary>
    From: TQuicAddress;
    /// <summary>The address it was sent to, where the sender names one; else of family
    /// None.</summary>
    ToAddress: TQuicAddress;
    DeliverAt: TQuicInstant;
    Order: Int64;
    Data: TBytes;
    /// <summary>The codepoint the receiving host reports for it.</summary>
    Ecn: TQuicEcn;
  end;

  /// <summary>What the link does to the ECN field, as the hosts and routers on a path would
  /// (RFC 9000 13.4).</summary>
  TSupportQuicEcnMode = (
    /// <summary>The host reads no ECN field: every datagram is reported NotEct.</summary>
    Absent,
    /// <summary>The field arrives as sent, with CePercent of the marked ones set to
    /// CE.</summary>
    Pass,
    /// <summary>A router clears the field.</summary>
    Bleach,
    /// <summary>A router rewrites ECT(0) as ECT(1).</summary>
    Remark,
    /// <summary>A path that drops every datagram marked ECT(0), ECT(1) or CE.</summary>
    DropMarked);

  /// <summary>
  /// A link in virtual time between two sides, with seeded loss, reordering and duplication,
  /// and datagrams dropped by their position. Each direction may also have a bottleneck: a
  /// rate at which it carries bytes, with a drop-tail queue in front of it. Deterministic for a
  /// seed.
  /// </summary>
  TSupportQuicLinkSimulator = class(TObject)
  strict private
  var
    FQueue: TList<TSupportQuicDatagram>;
    FState: UInt64;
    FOrder: Int64;
    FSent: array[TQuicSide] of Int32;
    FDropped: array[TQuicSide] of TList<Int32>;
    FBlocked: array[TQuicSide] of Boolean;
    FLost: Int32;
    FRate: array[TQuicSide] of UInt64;
    FQueueLimit: array[TQuicSide] of Int64;
    FBusyUntil: array[TQuicSide] of TQuicInstant;
    FQueueDrops: array[TQuicSide] of Int32;
    FMaxBytes: array[TQuicSide] of Int32;
    FSizes: array[TQuicSide] of TList<Int32>;
    function NextRandom(ABound: Int32): Int32;
    procedure Enqueue(ATowards: TQuicSide; ADeliverAt: TQuicInstant;
      const AFrom, ATo: TQuicAddress; const AData: TBytes; AEcn: TQuicEcn);
  public
  var
    /// <summary>The percentages of datagrams lost, delayed further and doubled.</summary>
    LossPercent, ReorderPercent, DuplicatePercent: Int32;
    /// <summary>The one-way delay.</summary>
    Delay: TQuicDuration;
    EcnMode: TSupportQuicEcnMode;
    /// <summary>The sides DropMarked drops what is sent to; both at first.</summary>
    DropMarkedTowards: set of TQuicSide;
    /// <summary>The percentage of marked datagrams set to CE in the Pass mode.</summary>
    CePercent: Int32;

    constructor Create(ASeed: UInt64);
    destructor Destroy; override;
    /// <summary>Drops the AIndex-th datagram, counted from 0, sent to ATowards.</summary>
    procedure Drop(ATowards: TQuicSide; AIndex: Int32);
    /// <summary>Drops everything sent to ATowards while set.</summary>
    procedure Block(ATowards: TQuicSide; ABlocked: Boolean);
    /// <summary>
    /// Makes what is sent to ATowards pass a bottleneck that carries ARateBytesPerSecond bytes
    /// each second, one datagram after the other. The bytes are those of the UDP payload: the
    /// headers of UDP and IP are not counted, so a goodput is to be compared with this rate as
    /// it is. A datagram that would leave more than AQueueBytes waiting, itself included, is
    /// dropped; 0 is no limit. A rate of 0 is no bottleneck. Set before anything is sent.
    /// </summary>
    procedure SetBottleneck(ATowards: TQuicSide; ARateBytesPerSecond: UInt64;
      AQueueBytes: Int64);
    /// <summary>Drops every datagram sent to ATowards of more than ABytes, as a path of a
    /// smaller MTU does; 0 is no limit. May be changed while the link runs.</summary>
    procedure SetMaxDatagramBytes(ATowards: TQuicSide; ABytes: Int32);
    /// <summary>The datagrams sent to ATowards of more than ABytes, those dropped for their
    /// size included.</summary>
    function CountLargerThan(ATowards: TQuicSide; ABytes: Int32): Int32;
    /// <summary>The largest datagram sent to ATowards, 0 when none was.</summary>
    function LargestSent(ATowards: TQuicSide): Int32;
    /// <summary>The datagrams the bottleneck queue dropped, sent to ATowards.</summary>
    function QueueDropCount(ATowards: TQuicSide): Int32;
    procedure Send(ATowards: TQuicSide; ANow: TQuicInstant; const AData: TBytes); overload;
    /// <summary>Sends a datagram that appears to come from AFrom.</summary>
    procedure Send(ATowards: TQuicSide; ANow: TQuicInstant; const AFrom: TQuicAddress;
      const AData: TBytes); overload;
    /// <summary>The same, sent with the codepoint AEcn.</summary>
    procedure Send(ATowards: TQuicSide; ANow: TQuicInstant; const AFrom: TQuicAddress;
      const AData: TBytes; AEcn: TQuicEcn); overload;
    /// <summary>The same, naming the address it was sent to.</summary>
    procedure Send(ATowards: TQuicSide; ANow: TQuicInstant; const AFrom, ATo: TQuicAddress;
      const AData: TBytes; AEcn: TQuicEcn); overload;
    function TryNextDelivery(out AWhen: TQuicInstant): Boolean;
    /// <summary>The next datagram due by ANow, in delivery order.</summary>
    function TryDeliver(ANow: TQuicInstant; out ADatagram: TSupportQuicDatagram): Boolean;
    /// <summary>The datagrams sent to ATowards, lost ones included.</summary>
    function SentCount(ATowards: TQuicSide): Int32;
    /// <summary>The datagrams LossPercent has dropped, either way; those dropped by position or
    /// while blocked do not count.</summary>
    function LostCount: Int32;
    /// <summary>The datagrams still on their way.</summary>
    function InFlight: Int32;
  end;

  /// <summary>
  /// The seeds of a test over a lossy link: from 1 upwards until the wanted number of runs
  /// count, which is when the link lost something. A run that does not count has to pass all
  /// the same.
  /// </summary>
  TSupportQuicLossySeeds = record
  strict private
  var
    FWanted, FCounted, FSeed: Int32;
  public
    constructor Create(AWanted: Int32);
    /// <summary>The seed of the next run; False once enough runs counted. Raises when three
    /// times the wanted number of seeds were not enough.</summary>
    function Next(out ASeed: Int32): Boolean;
    /// <summary>The run of the last seed ended; ACounts when it is one of those
    /// wanted.</summary>
    procedure Ran(ACounts: Boolean);
  end;

implementation

resourcestring
  STooFewLossyRuns = 'only %d of %d runs counted under %d seeds';

const
  SeedsPerWantedRun = 3;

{ TSupportQuicLossySeeds }

constructor TSupportQuicLossySeeds.Create(AWanted: Int32);
begin
  FWanted := AWanted;
  FCounted := 0;
  FSeed := 0;
end;

function TSupportQuicLossySeeds.Next(out ASeed: Int32): Boolean;
begin
  Result := FCounted < FWanted;
  if Result then
  begin
    if FSeed >= SeedsPerWantedRun * FWanted then
      raise EInvalidOpException.CreateResFmt(@STooFewLossyRuns, [FCounted, FWanted, FSeed]);
    Inc(FSeed);
  end;
  ASeed := FSeed;
end;

procedure TSupportQuicLossySeeds.Ran(ACounts: Boolean);
begin
  if ACounts then
    Inc(FCounted);
end;

{ TSupportQuicLinkSimulator }

constructor TSupportQuicLinkSimulator.Create(ASeed: UInt64);
var
  LSide: TQuicSide;
begin
  inherited Create;
  FQueue := TList<TSupportQuicDatagram>.Create;
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    FDropped[LSide] := TList<Int32>.Create;
    FSizes[LSide] := TList<Int32>.Create;
  end;
  FState := ASeed * UInt64($9E3779B97F4A7C15) + 1;
  Delay := 10000;
  DropMarkedTowards := [TQuicSide.Client, TQuicSide.Server];
end;

destructor TSupportQuicLinkSimulator.Destroy;
var
  LSide: TQuicSide;
begin
  for LSide := Low(TQuicSide) to High(TQuicSide) do
  begin
    FDropped[LSide].Free;
    FSizes[LSide].Free;
  end;
  FQueue.Free;
  inherited Destroy;
end;

function TSupportQuicLinkSimulator.NextRandom(ABound: Int32): Int32;
begin
  // xorshift
  FState := FState xor (FState shl 13);
  FState := FState xor (FState shr 7);
  FState := FState xor (FState shl 17);
  Result := Int32((FState shr 16) mod UInt64(ABound));
end;

procedure TSupportQuicLinkSimulator.Drop(ATowards: TQuicSide; AIndex: Int32);
begin
  FDropped[ATowards].Add(AIndex);
end;

procedure TSupportQuicLinkSimulator.Block(ATowards: TQuicSide; ABlocked: Boolean);
begin
  FBlocked[ATowards] := ABlocked;
end;

procedure TSupportQuicLinkSimulator.SetMaxDatagramBytes(ATowards: TQuicSide; ABytes: Int32);
begin
  FMaxBytes[ATowards] := ABytes;
end;

function TSupportQuicLinkSimulator.CountLargerThan(ATowards: TQuicSide;
  ABytes: Int32): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FSizes[ATowards].Count - 1 do
    if FSizes[ATowards][LI] > ABytes then
      Inc(Result);
end;

function TSupportQuicLinkSimulator.LargestSent(ATowards: TQuicSide): Int32;
var
  LI: Int32;
begin
  Result := 0;
  for LI := 0 to FSizes[ATowards].Count - 1 do
    if FSizes[ATowards][LI] > Result then
      Result := FSizes[ATowards][LI];
end;

procedure TSupportQuicLinkSimulator.SetBottleneck(ATowards: TQuicSide;
  ARateBytesPerSecond: UInt64; AQueueBytes: Int64);
begin
  FRate[ATowards] := ARateBytesPerSecond;
  FQueueLimit[ATowards] := AQueueBytes;
end;

function TSupportQuicLinkSimulator.QueueDropCount(ATowards: TQuicSide): Int32;
begin
  Result := FQueueDrops[ATowards];
end;

procedure TSupportQuicLinkSimulator.Enqueue(ATowards: TQuicSide; ADeliverAt: TQuicInstant;
  const AFrom, ATo: TQuicAddress; const AData: TBytes; AEcn: TQuicEcn);
var
  LDatagram: TSupportQuicDatagram;
begin
  LDatagram.Towards := ATowards;
  LDatagram.From := AFrom;
  LDatagram.ToAddress := ATo;
  LDatagram.DeliverAt := ADeliverAt;
  LDatagram.Order := FOrder;
  LDatagram.Ecn := AEcn;
  Inc(FOrder);
  LDatagram.Data := System.Copy(AData);
  FQueue.Add(LDatagram);
end;

procedure TSupportQuicLinkSimulator.Send(ATowards: TQuicSide; ANow: TQuicInstant;
  const AData: TBytes);
var
  LFrom: TQuicAddress;
begin
  LFrom := Default(TQuicAddress);
  Send(ATowards, ANow, LFrom, AData);
end;

procedure TSupportQuicLinkSimulator.Send(ATowards: TQuicSide; ANow: TQuicInstant;
  const AFrom: TQuicAddress; const AData: TBytes);
begin
  Send(ATowards, ANow, AFrom, AData, TQuicEcn.NotEct);
end;

procedure TSupportQuicLinkSimulator.Send(ATowards: TQuicSide; ANow: TQuicInstant;
  const AFrom: TQuicAddress; const AData: TBytes; AEcn: TQuicEcn);
var
  LTo: TQuicAddress;
begin
  LTo := Default(TQuicAddress);
  Send(ATowards, ANow, AFrom, LTo, AData, AEcn);
end;

procedure TSupportQuicLinkSimulator.Send(ATowards: TQuicSide; ANow: TQuicInstant;
  const AFrom, ATo: TQuicAddress; const AData: TBytes; AEcn: TQuicEcn);
var
  LIndex: Int32;
  LDeliverAt, LStart: TQuicInstant;
  LWaiting: Int64;
  LEcn: TQuicEcn;
begin
  LIndex := FSent[ATowards];
  Inc(FSent[ATowards]);
  FSizes[ATowards].Add(System.Length(AData));
  if (FMaxBytes[ATowards] > 0) and (System.Length(AData) > FMaxBytes[ATowards]) then
    Exit;
  if FBlocked[ATowards] or (FDropped[ATowards].IndexOf(LIndex) >= 0) then
    Exit;
  if (LossPercent > 0) and (NextRandom(100) < LossPercent) then
  begin
    Inc(FLost);
    Exit;
  end;
  if (EcnMode = TSupportQuicEcnMode.DropMarked) and (AEcn <> TQuicEcn.NotEct) and
    (ATowards in DropMarkedTowards) then
    Exit;
  LEcn := TQuicEcn.NotEct;
  case EcnMode of
    TSupportQuicEcnMode.DropMarked:
      LEcn := AEcn;
    TSupportQuicEcnMode.Pass:
    begin
      LEcn := AEcn;
      if (CePercent > 0) and (AEcn in [TQuicEcn.Ect0, TQuicEcn.Ect1]) and
        (NextRandom(100) < CePercent) then
        LEcn := TQuicEcn.Ce;
    end;
    TSupportQuicEcnMode.Remark:
      if AEcn = TQuicEcn.Ect0 then
        LEcn := TQuicEcn.Ect1
      else
        LEcn := AEcn;
  end;
  LDeliverAt := ANow + Delay;
  if FRate[ATowards] > 0 then
  begin
    // what is still to be carried ahead of this datagram is the time the bottleneck stays
    // busy, at its rate
    LStart := ANow;
    if FBusyUntil[ATowards] > LStart then
      LStart := FBusyUntil[ATowards];
    LWaiting := Int64((LStart - ANow) * FRate[ATowards] div 1000000);
    if (FQueueLimit[ATowards] > 0) and
      (LWaiting + System.Length(AData) > FQueueLimit[ATowards]) then
    begin
      Inc(FQueueDrops[ATowards]);
      Exit;
    end;
    FBusyUntil[ATowards] := LStart +
      (UInt64(System.Length(AData)) * 1000000 + FRate[ATowards] - 1) div FRate[ATowards];
    LDeliverAt := FBusyUntil[ATowards] + Delay;
  end;
  if (ReorderPercent > 0) and (NextRandom(100) < ReorderPercent) then
    Inc(LDeliverAt, UInt64(NextRandom(30000) + 1));
  Enqueue(ATowards, LDeliverAt, AFrom, ATo, AData, LEcn);
  if (DuplicatePercent > 0) and (NextRandom(100) < DuplicatePercent) then
    Enqueue(ATowards, LDeliverAt + UInt64(NextRandom(20000) + 1), AFrom, ATo, AData, LEcn);
end;

function TSupportQuicLinkSimulator.TryNextDelivery(out AWhen: TQuicInstant): Boolean;
var
  LI: Int32;
begin
  AWhen := 0;
  Result := False;
  for LI := 0 to FQueue.Count - 1 do
    if (not Result) or (FQueue[LI].DeliverAt < AWhen) then
    begin
      AWhen := FQueue[LI].DeliverAt;
      Result := True;
    end;
end;

function TSupportQuicLinkSimulator.TryDeliver(ANow: TQuicInstant;
  out ADatagram: TSupportQuicDatagram): Boolean;
var
  LI, LBest: Int32;
begin
  LBest := -1;
  for LI := 0 to FQueue.Count - 1 do
    if (FQueue[LI].DeliverAt <= ANow) and ((LBest < 0) or
      (FQueue[LI].DeliverAt < FQueue[LBest].DeliverAt) or
      ((FQueue[LI].DeliverAt = FQueue[LBest].DeliverAt) and
      (FQueue[LI].Order < FQueue[LBest].Order))) then
      LBest := LI;
  Result := LBest >= 0;
  if not Result then
    Exit;
  ADatagram := FQueue[LBest];
  FQueue.Delete(LBest);
end;

function TSupportQuicLinkSimulator.SentCount(ATowards: TQuicSide): Int32;
begin
  Result := FSent[ATowards];
end;

function TSupportQuicLinkSimulator.LostCount: Int32;
begin
  Result := FLost;
end;

function TSupportQuicLinkSimulator.InFlight: Int32;
begin
  Result := FQueue.Count;
end;

end.
