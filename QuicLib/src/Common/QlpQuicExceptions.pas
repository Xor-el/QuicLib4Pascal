{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicExceptions;

{$I ..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>Root of the QuicLib exception hierarchy.</summary>
  EBaseQuicException = class(Exception);

  /// <summary>An argument supplied to a public API was invalid.</summary>
  EQuicArgumentException = class(EBaseQuicException);

  /// <summary>An operation was attempted while in an invalid state.</summary>
  EQuicInvalidOperationException = class(EBaseQuicException);

  /// <summary>A requested capability is not supported.</summary>
  EQuicNotSupportedException = class(EBaseQuicException);

implementation

end.
