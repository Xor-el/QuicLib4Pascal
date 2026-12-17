{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicCryptoProvider;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpIQuicSecretBuffer,
  QlpQuicCryptoTypes;

type
  /// <summary>Raw HKDF (RFC 5869); labels are built by the caller. Single-threaded.</summary>
  IQuicHkdf = interface(IInterface)
    ['{B57DD482-8DC1-46C0-B2DC-9802A6FDDF11}']
    function HashLength: Int32;
    function Extract(const ASalt, AIkm: IQuicSecretBuffer): IQuicSecretBuffer;
    function Expand(const APrk: IQuicSecretBuffer; const AInfo: TBytes;
      ALength: Int32): IQuicSecretBuffer;
  end;

  /// <summary>Packet protection for one direction and key phase. Single-threaded.</summary>
  IQuicPacketKey = interface(IInterface)
    ['{ECF8BF87-074F-4CE7-B905-8E315312AD1C}']
    function TagSize: Int32;
    /// <summary>Seals in place. The nonce is the iv xor the left-padded packet number (RFC 9001
    /// 5.3); the associated data is APacket[AHeaderOffset, AHeaderLength); the payload follows
    /// the header and the tag is written after it. Returns payload plus tag length.</summary>
    function Seal(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, APayloadLength: Int32): Int32;
    /// <summary>Opens in place the ciphertext that follows the header. False on authentication
    /// failure or input shorter than the tag, with no plaintext left; bytes outside the
    /// ciphertext are untouched.</summary>
    function TryOpen(APacketNumber: UInt64; const APacket: TBytes;
      AHeaderOffset, AHeaderLength, ACiphertextLength: Int32; out APlainLength: Int32): Boolean;
  end;

  /// <summary>The header-protection key (RFC 9001 5.4). Single-threaded.</summary>
  IQuicHeaderKey = interface(IInterface)
    ['{FF4B08A4-9868-4E31-9E1E-8B14698282E6}']
    function SampleSize: Int32;
    procedure ComputeMask(const APacket: TBytes; ASampleOffset: Int32; out AMask: TQuicHeaderMask);
  end;

  /// <summary>A source of random bytes. Single-threaded: one per endpoint or
  /// connection.</summary>
  IQuicRandom = interface(IInterface)
    ['{534B84FC-96F4-437E-9F6D-12B573AEB1BE}']
    procedure Fill(const ABuffer: TBytes; AOffset, ALength: Int32);
  end;

  /// <summary>A thread-safe factory; every product is single-threaded. A provider that cannot
  /// build an algorithm raises EQuicNotSupportedException at creation.</summary>
  IQuicCryptoProvider = interface(IInterface)
    ['{F4B254D9-6BFE-4E7E-86C1-138FFDE6A63C}']
    function CreateHkdf(AHash: TQuicHashAlgorithm): IQuicHkdf;
    function CreatePacketKey(AAead: TQuicAeadAlgorithm;
      const AKey, AIv: IQuicSecretBuffer): IQuicPacketKey;
    function CreateHeaderKey(AAlgorithm: TQuicHeaderProtectionAlgorithm;
      const AKey: IQuicSecretBuffer): IQuicHeaderKey;
    function CreateRandom: IQuicRandom;
  end;

implementation

end.
