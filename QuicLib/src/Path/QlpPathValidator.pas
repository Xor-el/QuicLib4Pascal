{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpPathValidator;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicTimeMath;

type
  /// <summary>The validation of one path (RFC 9000 8.2): the challenges sent, their retries and
  /// the deadline. Data in, verdict out; the caller draws the unpredictable data from its
  /// random source. A new instance is a validation that is not active. Each path owns
  /// one.</summary>
  TPathValidator = class sealed(TObject)
  public const
    /// <summary>The bytes of a PATH_CHALLENGE or PATH_RESPONSE (RFC 9000 19.17).</summary>
    ChallengeLength = 8;
    /// <summary>The first challenge and two retries, when the deadline leaves room for
    /// them.</summary>
    MaxChallenges = 3;
  strict private
    FData: array[0..MaxChallenges - 1] of UInt64;
    FExpanded: array[0..MaxChallenges - 1] of Boolean;
    FSent: Int32;
    FNextSendAt, FDeadline: TQuicInstant;
    FProbeInterval: TQuicDuration;
    FActive: Boolean;
  public
    /// <summary>Begins a validation: the first challenge is due at once. ADeadline is the last
    /// instant a response counts (RFC 9000 8.2.4: three times the larger of the current probe
    /// timeout and that of the new path, from the start); AProbeInterval is the
    /// first gap between challenges, which doubles with each retry as the retransmissions of an
    /// Initial packet do (RFC 9000 8.2.1, 9.4; RFC 9002 6.2.1): the second challenge falls
    /// AProbeInterval after the start and the third 3 x AProbeInterval. None is due at or after
    /// the deadline, which no response outlives. Replaces one in progress.</summary>
    procedure Start(ANow: TQuicInstant; ADeadline: TQuicInstant; AProbeInterval: TQuicDuration);
    /// <summary>Whether a PATH_CHALLENGE is to be sent now; the caller reports its data with
    /// OnChallengeSent.</summary>
    function WantsChallenge(ANow: TQuicInstant): Boolean;
    /// <summary>AExpanded: the challenge went out in a datagram of at least 1200 bytes (RFC
    /// 9000 8.2.1).</summary>
    procedure OnChallengeSent(ANow: TQuicInstant; AData: UInt64; AExpanded: Boolean);
    /// <summary>True when AData answers a challenge sent in this validation.</summary>
    function Matches(AData: UInt64): Boolean;
    /// <summary>True when AData answers a challenge that went out in a datagram of at least
    /// 1200 bytes, whose answer shows that the path carries one.</summary>
    function IsExpanded(AData: UInt64): Boolean;
    /// <summary>Whether ANow is past the deadline.</summary>
    function IsExpired(ANow: TQuicInstant): Boolean;
    /// <summary>The earlier of the next retry and the instant the validation expires, the one
    /// after the deadline; False when not active.</summary>
    function TryGetNextDeadline(out ADeadline: TQuicInstant): Boolean;
    /// <summary>The instant the validation expires, the one after the deadline.</summary>
    function ExpiryInstant: TQuicInstant;
    procedure Stop;

    property Active: Boolean read FActive;
    /// <summary>The challenges sent so far.</summary>
    property SentCount: Int32 read FSent;
  end;

implementation

{ TPathValidator }

procedure TPathValidator.Start(ANow: TQuicInstant; ADeadline: TQuicInstant;
  AProbeInterval: TQuicDuration);
begin
  FActive := True;
  FSent := 0;
  FNextSendAt := ANow;
  FDeadline := ADeadline;
  FProbeInterval := AProbeInterval;
end;

function TPathValidator.WantsChallenge(ANow: TQuicInstant): Boolean;
begin
  Result := FActive and (FSent < MaxChallenges) and (ANow >= FNextSendAt) and
    (ANow < FDeadline);
end;

procedure TPathValidator.OnChallengeSent(ANow: TQuicInstant; AData: UInt64;
  AExpanded: Boolean);
var
  LGap: TQuicDuration;
begin
  if (not FActive) or (FSent >= MaxChallenges) then
    Exit;
  FData[FSent] := AData;
  FExpanded[FSent] := AExpanded;
  Inc(FSent);
  // the first gap is the interval, the next twice that
  if FProbeInterval > High(TQuicDuration) shr (FSent - 1) then
    LGap := High(TQuicDuration)
  else
    LGap := FProbeInterval shl (FSent - 1);
  FNextSendAt := TQuicTimeMath.Add(ANow, LGap);
end;

function TPathValidator.IsExpanded(AData: UInt64): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 0 to FSent - 1 do
    if FData[LI] = AData then
      Exit(FExpanded[LI]);
end;

function TPathValidator.Matches(AData: UInt64): Boolean;
var
  LI: Int32;
begin
  Result := False;
  if not FActive then
    Exit;
  for LI := 0 to FSent - 1 do
    if FData[LI] = AData then
      Exit(True);
end;

function TPathValidator.IsExpired(ANow: TQuicInstant): Boolean;
begin
  Result := FActive and (ANow > FDeadline);
end;

function TPathValidator.TryGetNextDeadline(out ADeadline: TQuicInstant): Boolean;
begin
  Result := FActive;
  ADeadline := TQuicTimeMath.Add(FDeadline, 1);
  if Result and (FSent < MaxChallenges) and (FNextSendAt < FDeadline) then
    ADeadline := FNextSendAt;
end;

function TPathValidator.ExpiryInstant: TQuicInstant;
begin
  Result := TQuicTimeMath.Add(FDeadline, 1);
end;

procedure TPathValidator.Stop;
begin
  FActive := False;
end;

end.
