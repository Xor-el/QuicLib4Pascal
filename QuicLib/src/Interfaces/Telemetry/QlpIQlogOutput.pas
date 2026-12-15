{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQlogOutput;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils;

type
  /// <summary>
  /// Takes the bytes of one qlog file, on the thread that drives its connection. A method that
  /// raises ends the trace of that connection; releasing the output must not raise.
  /// </summary>
  IQlogOutput = interface(IInterface)
    ['{2A61E336-4FF2-4952-9259-4B99DC5C3E0A}']
    /// <summary>The next ACount bytes of AData, the caller's again on return.</summary>
    procedure Write(const AData: TBytes; ACount: Int32);
    procedure Flush;
  end;

  /// <summary>Makes the output of each traced connection. Safe from any thread when shared
  /// between endpoints that run on several.</summary>
  IQlogOutputFactory = interface(IInterface)
    ['{96C55C2C-035E-4828-AA13-B0E1C94B400A}']
    /// <summary>The output named AName, the connection's original Destination Connection ID in
    /// hex, "_" and "client" or "server"; nil for none.</summary>
    function CreateOutput(const AName: string): IQlogOutput;
  end;

implementation

end.
