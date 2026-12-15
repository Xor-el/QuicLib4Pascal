{ *********************************************************************************** }
{ *                                 QuicLib Library                                 * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit QlpIQuicPaths;

{$I ..\..\Include\QuicLib.inc}

interface

uses
  QlpQuicCommonTypes,
  QlpQuicConnectionTypes;

type
  /// <summary>
  /// The paths of a connection (RFC 9000 9), each named by an id from the moment it is opened.
  /// A client opens them and moves between them. A server opens none and answers Probe, Switch
  /// and Abandon with NotClient; it lists the paths it has heard from: the one it sends on, the
  /// one it left, and those the client probes, which read Probing as it does not challenge them,
  /// but for one at its preferred address. The host delivers the datagrams that arrive on each
  /// local address it has named, with it in TQuicDatagramInfo.Local, and sends each transmit
  /// from its Local. Single-threaded, as the connection.
  ///
  /// A path that fails to validate is given up with PathValidationFailed. A path is also given
  /// up, with no event, when it is: the one left by a validated move, three probe timeouts
  /// after it; an unvalidated current path that a Switch leaves; the path kept for a return,
  /// when a later move keeps another. Its id is then unknown.
  ///
  /// A move to the preferred address gives up the other paths to the address it leaves, and a
  /// Switch before that move gives up the probe of the preferred address that it replaces from
  /// the new local address: with PathValidationFailed for a path being validated, and with no
  /// event otherwise.
  ///
  /// A client whose server offers a preferred address probes it on a path of its own once the
  /// handshake is confirmed, and moves there when the probe is validated (RFC 9000 9.6), unless
  /// IQuicClientConfigBuilder.WithPreferredAddressMigration is off: PathValidated, then
  /// PathSwitched. PathValidationFailed reports that the probe failed, and the connection stays
  /// where it is. A Switch before the move probes the preferred address again from the new
  /// local address.
  /// </summary>
  IQuicPaths = interface(IInterface)
    ['{47D9A2B6-1F8E-4C35-A0D4-93B7E65C82F1}']
    /// <summary>
    /// Opens a path from ALocal to the server's current address and validates it with
    /// PATH_CHALLENGE (RFC 9000 8.2, 9.1) without moving to it: probing packets only, on a
    /// connection ID of its own. APath names it; PathValidated or PathValidationFailed follows,
    /// and a path that fails is given up. On a path held already it starts the validation
    /// afresh, unless one runs, and a path left by a Switch that is probed is kept until Abandon.
    /// A validated path is not kept alive, so probe it again before relying on it after a while.
    /// Each path probed at once takes a connection ID of the server, and the server needs one of
    /// the client's to answer each: to probe N paths at once, the server's
    /// active_connection_id_limit must be at least N + 1 (2 for a server that sends none; this
    /// library sends 5 unless set).
    /// Raises EQuicArgumentException for an ALocal of family None, or for an IPv4 one when the
    /// server's address is an IPv6 one that is not IPv4-mapped.
    /// </summary>
    function Probe(ANow: TQuicInstant; const ALocal: TQuicAddress;
      out APath: TQuicPathId): TQuicPathRequestResult;
    /// <summary>
    /// Moves the connection to APath (RFC 9000 9.2): at once, validated or not, and PathSwitched
    /// follows. An unvalidated path is validated meanwhile; on failure the connection returns to
    /// the path it left (PathValidationFailed, then PathSwitched), or ends with NoViablePath when
    /// that was given up.
    /// The path left is given up once the move is validated and three probe timeouts have passed,
    /// and until then Switch returns to it. To move at once, as when the old network is gone,
    /// call Probe and then Switch.
    ///
    /// Switch to a preferred-address path that is not validated yet moves nothing by itself: the
    /// connection moves there when it is validated. Once it has moved, it does not go back to
    /// the server's first address (ServerAddressLeft, RFC 9000 9.6.1).
    ///
    /// A connection ID is never sent from two local addresses, nor to two remote ones, but for
    /// the one a server keeps when its client's address changes under it (RFC 9000 9.5). When
    /// the peer retires the ID of the current path and has given no other that is unused, the
    /// path sends nothing: the connection ends with NoViablePath unless a NEW_CONNECTION_ID, or
    /// a Switch, gives it an ID within three probe timeouts. When a move fails and the path
    /// returned to has no ID in that way, the connection ends at once.
    /// </summary>
    function Switch(ANow: TQuicInstant; APath: TQuicPathId): TQuicPathRequestResult;
    /// <summary>Gives up a path that is not current and retires its connection ID. Giving up the
    /// path left by a move that is not validated leaves nothing to return to.</summary>
    function Abandon(ANow: TQuicInstant; APath: TQuicPathId): TQuicPathRequestResult;
    /// <summary>The path data goes on.</summary>
    function Current: TQuicPathId;
    /// <summary>False when the connection has no such path.</summary>
    function TryGetInfo(APath: TQuicPathId; out AInfo: TQuicPathInfo): Boolean;
    function Count: Int32;
    /// <summary>The id of the path at AIndex, from 0, which holds only until the paths change.
    /// Raises EQuicArgumentException for an index out of range.</summary>
    function IdAt(AIndex: Int32): TQuicPathId;
  end;

implementation

end.
