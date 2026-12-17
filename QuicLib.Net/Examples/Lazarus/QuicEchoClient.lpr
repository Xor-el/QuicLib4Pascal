program QuicEchoClient;

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

{$APPTYPE CONSOLE}

uses
  {$IFDEF UNIX}cthreads, cwstring,{$ENDIF}
  SysUtils,
  QuicEchoExampleBase in '..\src\QuicEchoExampleBase.pas',
  QuicEchoClientExample in '..\src\QuicEchoClientExample.pas';

begin
  Halt(TQuicEchoClientExample.Run);
end.
