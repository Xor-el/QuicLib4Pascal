program TransferBench;

{$mode delphi}

uses
  {$IFDEF UNIX}cthreads,{$ENDIF}
  TransferBenchmark;

begin
  Halt(TTransferBenchmark.Run);
end.
