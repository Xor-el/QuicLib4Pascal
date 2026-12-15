program QuicEchoServer;

{$APPTYPE CONSOLE}

uses
  SysUtils,
  QuicEchoExampleBase in '..\src\QuicEchoExampleBase.pas',
  QuicEchoServerExample in '..\src\QuicEchoServerExample.pas';

begin
  Halt(TQuicEchoServerExample.Run);
end.
