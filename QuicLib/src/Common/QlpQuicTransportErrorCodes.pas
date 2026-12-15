{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpQuicTransportErrorCodes;

{$I ..\Include\QuicLib.inc}

interface

type
  /// <summary>Transport error codes: RFC 9000 20.1 (with the codes RFC 9001 uses) and
  /// RFC 9368 10.2. An open registry: constants, not an enum.</summary>
  TQuicTransportErrorCodes = class sealed(TObject)
  public const
    NoError = UInt64($00);
    InternalError = UInt64($01);
    ConnectionRefused = UInt64($02);
    FlowControlError = UInt64($03);
    StreamLimitError = UInt64($04);
    StreamStateError = UInt64($05);
    FinalSizeError = UInt64($06);
    FrameEncodingError = UInt64($07);
    TransportParameterError = UInt64($08);
    ConnectionIdLimitError = UInt64($09);
    ProtocolViolation = UInt64($0A);
    InvalidToken = UInt64($0B);
    ApplicationError = UInt64($0C);
    CryptoBufferExceeded = UInt64($0D);
    KeyUpdateError = UInt64($0E);
    AeadLimitReached = UInt64($0F);
    NoViablePath = UInt64($10);
    VersionNegotiationError = UInt64($11);
    // CRYPTO_ERROR is this base plus the TLS alert (RFC 9001 4.8)
    CryptoErrorBase = UInt64($0100);
    CryptoErrorLast = UInt64($01FF);
  end;

implementation

end.
