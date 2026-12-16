{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicNetVerdictPool;

{$I ..\..\QuicLib\src\Include\QuicLib.inc}

interface

uses
  SysUtils,
  QlpQuicNetStates;

type
  /// <summary>
  /// The verdict workers of a client or server and the parks waiting for one. The core, its I/O
  /// thread and every worker hold it, so it lives as long as any of them; it holds none of
  /// them. It has a lock of its own, under which it calls nothing but SetEvent and the Wake of
  /// the socket set, and which is never taken together with the owner lock.
  /// </summary>
  IQuicNetVerdictPool = interface(IInterface)
    ['{3A073CAD-DC90-4D67-9393-7D57791EA2AC}']
    // the I/O thread
    /// <summary>Gives a park to a worker, or keeps it for one, within the two limits. False
    /// when it cannot be, and is to be rejected; True too once the pool is shut, which takes no
    /// park.</summary>
    function Admit(const AJob: TQuicNetVerdictJob; AMaxWorkers, AMaxQueued: Int32): Boolean;
    /// <summary>Takes one verdict a worker has delivered; that worker then gets the oldest
    /// waiting park. False when there is none, or once the pool is shut.</summary>
    function TakeVerdict(out AVerdict: TQuicNetVerdict): Boolean;
    /// <summary>Drops the park of ASerial if it still waits.</summary>
    procedure Remove(ASerial: UInt64);
    /// <summary>Drops every waiting park.</summary>
    procedure Clear;

    // any thread
    /// <summary>What the thread that closes the sockets calls first: from then on no worker
    /// wakes the set or is given a park, and each one waiting for a park ends. A worker in its
    /// resolver ends when that returns. Safe to call again.</summary>
    procedure Shut;
    /// <summary>Waits until no worker is left but one the caller runs on.</summary>
    function AwaitWorkers(ADeadline: Int64): Boolean;
    /// <summary>Whether a verdict worker runs on that thread.</summary>
    function IsWorker(AThreadId: TThreadID): Boolean;
    /// <summary>The workers with a park.</summary>
    function Occupied: Int32;
    /// <summary>The parks waiting for a worker.</summary>
    function Queued: Int32;

    // a worker, which names itself by the number it was made with
    /// <summary>Waits for a park; False once the pool is shut.</summary>
    function NextJob(AWorker: UInt64; out AJob: TQuicNetVerdictJob): Boolean;
    /// <summary>Leaves the verdict for the I/O thread and wakes it; False once the pool is
    /// shut, which takes none.</summary>
    function Deliver(AWorker: UInt64; const AVerdict: TQuicNetVerdict): Boolean;
    /// <summary>The worker is gone: its mailbox is freed.</summary>
    procedure Retire(AWorker: UInt64);
  end;

implementation

end.
