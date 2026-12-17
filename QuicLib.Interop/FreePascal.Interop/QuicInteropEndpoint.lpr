program QuicInteropEndpoint;

{$MODE DELPHI}{$H+}

// The hq-interop file transfer endpoint, a client or a server, which the interop runner and the
// direct interop matrix both run.
// Usage: QuicInteropEndpoint server|client --testcase NAME [options] [URL...].

uses
  {$IFDEF UNIX}cthreads, cwstring,{$ENDIF}
  QuicInteropProgram;

begin
  ExitCode := TQuicInteropProgram.Run;
end.
