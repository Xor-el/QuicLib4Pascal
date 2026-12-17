{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicTraceSink;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectionHandle,
  QlpQuicTraceTypes;

type
  /// <summary>
  /// Takes the trace events of a connection, on the thread that calls into it. It must not call
  /// into the connection and must not raise. The events show the plaintext of the packets: the
  /// view in an event is valid only during Write.
  /// </summary>
  IQuicTraceSink = interface(IInterface)
    ['{0658AFEB-FC92-4F49-97CF-CB3CBE8BD013}']
    procedure Write(const AEvent: TQuicTraceEvent);
  end;

  /// <summary>Gives each new connection its sink, or nil for no trace of it. Thread-safe: a
  /// configuration is shared, and the I/O thread of each client calls it. A sink given to more
  /// than one connection must be thread-safe too.</summary>
  IQuicTraceSinkFactory = interface(IInterface)
    ['{701817FD-5E4B-4C78-8343-57839D61FFF5}']
    function CreateSink(AHandle: TQuicConnectionHandle): IQuicTraceSink;
  end;

implementation

end.
