program ppc64lo;
{$mode objfpc}
// Brings the loopback interface up. The guest root filesystem has no ip or ifconfig, and the
// kernel leaves lo down until something asks for it.
uses BaseUnix, Sockets;
const
  SIOCGIFFLAGS = $8913;
  SIOCSIFFLAGS = $8914;
  IFF_UP = $1;
  IFF_RUNNING = $40;
type
  TIfReq = packed record
    Name: array[0..15] of AnsiChar;
    Flags: SmallInt;
    Pad: array[0..21] of Byte;
  end;
var
  S: cint;
  R: TIfReq;
begin
  S := fpsocket(AF_INET, SOCK_DGRAM, 0);
  FillChar(R, SizeOf(R), 0);
  R.Name := 'lo';
  if fpioctl(S, SIOCGIFFLAGS, @R) <> 0 then
  begin
    WriteLn('SIOCGIFFLAGS failed');
    Halt(1);
  end;
  R.Flags := R.Flags or IFF_UP or IFF_RUNNING;
  if fpioctl(S, SIOCSIFFLAGS, @R) <> 0 then
  begin
    WriteLn('SIOCSIFFLAGS failed');
    Halt(1);
  end;
  WriteLn('lo up');
end.
