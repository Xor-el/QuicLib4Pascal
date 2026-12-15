{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpStreamTypes;

{$I ..\Include\QuicLib.inc}

interface

uses
  QlpQuicConnectionTypes;

type
  TStreamSentKind = (Data, ResetStream, StopSending, MaxData, MaxStreamData, MaxStreams,
    DataBlocked, StreamDataBlocked, StreamsBlocked);

  /// <summary>
  /// What one packet carried for the streams, kept to act on its acknowledgment or loss: a
  /// description and never a copy of data. Pass by const or var.
  /// </summary>
  TStreamSent = record
    Kind: TStreamSentKind;
    StreamId: UInt64;
    /// <summary>The offset of Data, else the limit a MAX_* or *_BLOCKED frame gave.</summary>
    Value: UInt64;
    /// <summary>Data.</summary>
    Length: Int32;
    Fin: Boolean;
    /// <summary>MaxStreams and StreamsBlocked.</summary>
    Direction: TQuicStreamDirection;
  end;

implementation

end.
