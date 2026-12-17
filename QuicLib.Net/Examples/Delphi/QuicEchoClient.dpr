program QuicEchoClient;

{$APPTYPE CONSOLE}

uses
  SysUtils,
  QuicEchoExampleBase in '..\src\QuicEchoExampleBase.pas',
  QuicEchoClientExample in '..\src\QuicEchoClientExample.pas';

begin
  Halt(TQuicEchoClientExample.Run);
end.
