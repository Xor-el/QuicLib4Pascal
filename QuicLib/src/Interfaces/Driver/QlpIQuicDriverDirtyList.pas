{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicDriverDirtyList;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectionHandle;

type
  /// <summary>The connections a driver has to poll again. For drivers and connections
  /// only.</summary>
  IQuicDriverDirtyList = interface(IInterface)
    ['{BE2078C3-579D-4DDB-A552-673AB3EE9739}']
    procedure MarkDirty(AHandle: TQuicConnectionHandle);
  end;

  /// <summary>The driver's own view of its dirty list: it also takes what was marked. A
  /// connection sees only IQuicDriverDirtyList.</summary>
  IQuicDriverDirtyQueue = interface(IQuicDriverDirtyList)
    ['{94CE6CBB-B837-4D53-A87C-7E734CE31AAC}']
    /// <summary>Takes one marked connection; False when none is marked.</summary>
    function TryTake(out AHandle: TQuicConnectionHandle): Boolean;
  end;

  /// <summary>How a driver joins a connection to its dirty list. For drivers and connections
  /// only.</summary>
  IQuicDriverAttach = interface(IInterface)
    ['{36D6B54C-0EAB-4CEE-9C27-8C77B55DD03F}']
    /// <summary>Raises EQuicInvalidOperationException when already attached.</summary>
    procedure AttachDriver(const AList: IQuicDriverDirtyList; AHandle: TQuicConnectionHandle);
    /// <summary>A second call does nothing.</summary>
    procedure DetachDriver;
  end;

implementation

end.
