{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

{$IF FPC_FULLVERSION < 30202}
  {$MESSAGE ERROR 'This Library requires FreePascal 3.2.2 or higher.'}
{$IFEND}

{============================== CPU Architecture ==============================}

{$IFDEF FPC_LITTLE_ENDIAN}
  {$DEFINE QUICLIB_LITTLE_ENDIAN}
{$ENDIF}

{$IFDEF FPC_REQUIRES_PROPER_ALIGNMENT}
  {$DEFINE QUICLIB_REQUIRES_PROPER_ALIGNMENT}
{$ENDIF}

{$IFDEF CPU386}
  {$DEFINE QUICLIB_I386}
{$ENDIF}

{$IFDEF CPUX64}
  {$DEFINE QUICLIB_X86_64}
{$ENDIF}

{$IFDEF CPUARM}
  {$DEFINE QUICLIB_ARM32}
{$ENDIF}

{$IFDEF CPUAARCH64}
  {$DEFINE QUICLIB_AARCH64}
{$ENDIF}

{================================= Target OS ==================================}

{$IFDEF MSWINDOWS}
  {$DEFINE QUICLIB_MSWINDOWS}
{$ENDIF}

{$IFDEF UNIX}
  {$DEFINE QUICLIB_UNIX}
{$ENDIF}

{$IFDEF ANDROID}
  {$DEFINE QUICLIB_ANDROID}
  {$UNDEF QUICLIB_UNIX}
{$ENDIF}

{$IF DEFINED(IOS) OR DEFINED(IPHONESIM)}
  {$DEFINE QUICLIB_IOS}
  {$UNDEF QUICLIB_UNIX}
{$IFEND}

{$IF DEFINED(DARWIN) AND NOT DEFINED(QUICLIB_IOS)}
  {$DEFINE QUICLIB_MACOS}
  {$UNDEF QUICLIB_UNIX}
{$IFEND}

{$IFDEF FREEBSD}
  {$DEFINE QUICLIB_FREEBSD}
{$ENDIF}

{$IFDEF NETBSD}
  {$DEFINE QUICLIB_NETBSD}
{$ENDIF}

{$IFDEF OPENBSD}
  {$DEFINE QUICLIB_OPENBSD}
{$ENDIF}

{$IFDEF DRAGONFLY}
  {$DEFINE QUICLIB_DRAGONFLY}
{$ENDIF}

{$IF DEFINED(QUICLIB_FREEBSD)
   OR DEFINED(QUICLIB_NETBSD)
   OR DEFINED(QUICLIB_OPENBSD)
   OR DEFINED(QUICLIB_DRAGONFLY)}
  {$DEFINE QUICLIB_BSD}
  {$UNDEF QUICLIB_UNIX}
{$IFEND}

// NetBSD, OpenBSD and DragonFly need a sockaddr_in that starts with its length
{$IF DEFINED(QUICLIB_NETBSD)
   OR DEFINED(QUICLIB_OPENBSD)
   OR DEFINED(QUICLIB_DRAGONFLY)}
  {$DEFINE QUICLIB_SOCKADDR_NEEDS_LEN}
{$IFEND}

{$IFDEF LINUX}
  {$DEFINE QUICLIB_LINUX}
  {$UNDEF QUICLIB_UNIX}
{$ENDIF}

{$IFDEF SOLARIS}
  {$DEFINE QUICLIB_SOLARIS}
  {$UNDEF QUICLIB_UNIX}
{$ENDIF}

{$IF DEFINED(QUICLIB_ANDROID)
   OR DEFINED(QUICLIB_LINUX)
   OR DEFINED(QUICLIB_IOS)
   OR DEFINED(QUICLIB_MACOS)
   OR DEFINED(QUICLIB_BSD)
   OR DEFINED(QUICLIB_SOLARIS)
   OR DEFINED(QUICLIB_UNIX)}
  {$DEFINE QUICLIB_UNIXLIKE}
{$IFEND}

{$IF NOT DEFINED(QUICLIB_MSWINDOWS)
   AND NOT DEFINED(QUICLIB_ANDROID)
   AND NOT DEFINED(QUICLIB_IOS)
   AND NOT DEFINED(QUICLIB_MACOS)
   AND NOT DEFINED(QUICLIB_BSD)
   AND NOT DEFINED(QUICLIB_LINUX)
   AND NOT DEFINED(QUICLIB_SOLARIS)
   AND NOT DEFINED(QUICLIB_UNIX)}
  {$MESSAGE ERROR 'UNSUPPORTED TARGET.'}
{$IFEND}

{======================= Compiler Mode & Optimizations ========================}

{$MODE DELPHI}
{$MACRO ON}
{$NOTES OFF}
