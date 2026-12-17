program PacketProtectionBench;

{$mode delphi}

uses
  {$IFDEF UNIX}cthreads,{$ENDIF}
  PacketProtectionBenchmark;

begin
  TPacketProtectionBenchmark.Run;
end.
