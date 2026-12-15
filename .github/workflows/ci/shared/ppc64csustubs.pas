unit ppc64csustubs;
{$mode objfpc}
// Empty definitions of __libc_csu_init and __libc_csu_fini, the start-up hooks the FPC RTL
// expects from the C library and that the guest's glibc does not export (same as csu-stubs.c).
interface
implementation
procedure LibcCsuInit; cdecl; public name '__libc_csu_init';
begin
end;
procedure LibcCsuFini; cdecl; public name '__libc_csu_fini';
begin
end;
end.
