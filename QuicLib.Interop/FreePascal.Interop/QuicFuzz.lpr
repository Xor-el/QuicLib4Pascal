program QuicFuzz;

{$MODE DELPHI}{$H+}

// No-network fuzzer over the packet, frame and transport parameter decoders, the stream managers,
// and connections and server endpoints under null TLS and crypto: the seed and regression corpus,
// then a mutation run.
// Usage: QuicFuzz [--iterations N | --minutes M | --rounds R] [--seed S|random] [--corpus DIR].

uses
  {$IFDEF UNIX}cthreads, cwstring,{$ENDIF}
  QuicFuzzRunner;

begin
  ExitCode := TQuicFuzzRunner.Run;
end.
