program QuicEchoServer;

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

{$APPTYPE CONSOLE}

uses
  {$IFDEF UNIX}cthreads, cwstring,{$ENDIF}
  SysUtils,
  QuicEchoExampleBase in '..\src\QuicEchoExampleBase.pas',
  QuicEchoServerExample in '..\src\QuicEchoServerExample.pas';

begin
  Halt(TQuicEchoServerExample.Run);
end.
