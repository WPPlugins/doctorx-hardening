<?php
/**
 * Host names on the sign-in guard's trusted list (for example a dynamic name for the owner's house, whose address
 * changes). Nothing of this runs until a name is written on the list.
 *
 * - The site looks each name up every 15 minutes (a scheduled job, one DNS lookup per name, at most five names). On a
 *   network the answer is shared by every site for 10 minutes, so the same name is not looked up once per site.
 * - The guard, the probe ban, the server lines and the Cloudflare rules read the name as the one address it points
 *   to now (see DoctorX_Hardening_Guard::trusted_text()). The old address is no longer trusted after a change.
 * - A name gives at most one address of each kind, written without a range: no 0.0.0.0/0, no network. A lookup that
 *   answers with a private address, a reserved address or more than one address keeps the last good address and
 *   says so on the screen. A name that no longer has an address of a kind keeps it until the next lookup, and a name
 *   whose lookups fail keeps it for a day at most (see refresh()).
 * - With "Follow the name at Cloudflare" ticked (off until ticked), a change puts the new address in place of the
 *   old one in the DoctorX trusted-address rule of the ticked zones and in the trusted addresses the other DoctorX
 *   rules leave out, and nothing else (see DoctorX_Hardening_Cloudflare::office_follow()). The change is written to
 *   the activity record.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Trusted_Names {

	/**
	 * What each name pointed to: name => ip (IPv4), ip6 (IPv6), at (last good lookup), tried, note (IPv4), note6
	 * (IPv6), seen, was, changed, cloudflare, wait (zone id => the address that zone still holds after Cloudflare
	 * refused a change), lines (the addresses in the server lines when they were last shown or copied).
	 */
	const OPTION = 'doctorx_hardening_trusted_names';

	/** The scheduled lookup. */
	const HOOK = 'doctorx_hardening_trusted_names';

	/** Its interval's name (15 minutes). */
	const EVERY = 'doctorx_hardening_15min';

	/** Names looked up at most. */
	const MAX = 5;

	/** How long one answer is used, by every site of a network (seconds): less than the job's 15 minutes. */
	const KEEP = 600;

	/**
	 * A name that answers without an address of a kind keeps that address until a second lookup in a row finds none
	 * either, at least this long after the first (seconds: about one more scheduled lookup).
	 */
	const GRACE = 840;

	/** A name whose lookups all failed for longer than this (seconds: a day) no longer makes its last address trusted. */
	const STALE = 86400;

	/** The two kinds of address: the state's key for each. */
	const KINDS = array( 4 => 'ip', 6 => 'ip6' );

	/** Old addresses kept per name (for the list of DoctorX rules that still hold one). */
	const FORMER = 8;

	/** While refresh() follows a change: the names' new state, read before it is saved (name => state). */
	private static $now = array();

	/**
	 * Is an entry of the list a host name (letters, digits and dashes, at least one dot, a last part that is not a
	 * number)? An address or a range is not.
	 *
	 * @param string $item Entry.
	 * @return bool
	 */
	public static function is_name( $item ) {
		$item = strtolower( (string) $item );
		if ( strlen( $item ) > 253 || false !== filter_var( $item, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		return (bool) preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $item );
	}

	/**
	 * The names on a list.
	 *
	 * @param string $text The list (one entry per line or comma).
	 * @return string[]
	 */
	public static function names_in( $text ) {
		$out = array();
		foreach ( preg_split( '/[\s,]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			if ( self::is_name( $item ) ) {
				$out[] = strtolower( $item );
			}
		}
		return array_slice( array_values( array_unique( $out ) ), 0, self::MAX );
	}

	/** @return string[] The names on the saved trusted list. */
	public static function names() {
		return self::names_in( (string) DoctorX_Hardening_Guard::settings()['trusted'] );
	}

	/** @return array What each name pointed to (see OPTION). */
	public static function state() {
		$s = get_option( self::OPTION, array() );
		$s = is_array( $s ) ? $s : array();
		return self::$now ? array_merge( $s, self::$now ) : $s;
	}

	/**
	 * The addresses the names pointed to before and no longer do (address => name, new: the address of that kind the
	 * name has now, '' when none).
	 *
	 * @return array
	 */
	public static function former() {
		$out = array();
		foreach ( self::state() as $name => $e ) {
			foreach ( (array) ( $e['former'] ?? array() ) as $ip => $key ) {
				$key = in_array( $key, self::KINDS, true ) ? $key : 'ip';
				$now = (string) ( $e[ $key ] ?? '' );
				if ( (string) $ip !== $now ) {
					$out[ (string) $ip ] = array( 'name' => (string) $name, 'new' => $now );
				}
			}
		}
		return $out;
	}

	/**
	 * A list with each name written as the one address it points to now (a name with no good address yet is left
	 * out). A list without a name comes back exactly as it was.
	 *
	 * @param string $text The list.
	 * @return string
	 */
	public static function swap( $text ) {
		$text  = (string) $text;
		$items = preg_split( '/[\s,]+/', $text, -1, PREG_SPLIT_NO_EMPTY );
		$named = false;
		foreach ( $items as $item ) {
			if ( self::is_name( $item ) ) {
				$named = true;
				break;
			}
		}
		if ( ! $named ) {
			return $text;
		}
		$state = self::state();
		$out   = array();
		foreach ( $items as $item ) {
			if ( ! self::is_name( $item ) ) {
				$out[] = $item;
				continue;
			}
			foreach ( self::KINDS as $key ) {
				$ip = isset( $state[ strtolower( $item ) ][ $key ] ) ? (string) $state[ strtolower( $item ) ][ $key ] : '';
				if ( '' !== self::good( $ip ) ) {
					$out[] = $ip; // One address of each kind, no range.
				}
			}
		}
		return implode( "\n", $out );
	}

	/**
	 * One address that may be trusted: public, not reserved, not unspecified. Returned as the guard reads it.
	 *
	 * @param string $ip Address.
	 * @return string '' when it may not.
	 */
	public static function good( $ip ) {
		return '' === self::why_not( $ip ) ? DoctorX_Hardening_Guard::plain( $ip ) : '';
	}

	/**
	 * Why an address may not be trusted from a name ('' when it may).
	 *
	 * @param string $ip   Address.
	 * @param bool   $deep Also refuse an address many people share: one of Cloudflare's edges or this website's own
	 *                     (asked when a lookup answers, not each time the guard reads the list).
	 * @return string private, reserved, shared or none.
	 */
	public static function why_not( $ip, $deep = false ) {
		$one = DoctorX_Hardening_Guard::plain( (string) $ip );
		if ( '' === $one ) {
			return 'none';
		}
		if ( false === filter_var( $one, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE ) || DoctorX_Hardening_Guard::in_list( $one, '100.64.0.0/10 fc00::/7' ) ) {
			return 'private'; // 100.64.0.0/10 is the carriers' shared space: many homes at once.
		}
		// IPv6: also the ranges an older PHP does not know, and those that stand for IPv4 addresses (64:ff9b::, 2002::).
		if ( false === filter_var( $one, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE ) || DoctorX_Hardening_Guard::in_list( $one, '0.0.0.0/8 224.0.0.0/3 ::/128 ::1/128 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16 fe80::/10 fec0::/10 ff00::/8' ) ) {
			return 'reserved';
		}
		if ( $deep && ( DoctorX_Hardening_Guard::is_edge( $one ) || in_array( $one, self::own(), true ) ) ) {
			return 'shared';
		}
		return '';
	}

	/**
	 * This website's own addresses: the server's, and those its own host name points to.
	 *
	 * @return string[]
	 */
	private static function own() {
		$out = array();
		if ( isset( $_SERVER['SERVER_ADDR'] ) ) {
			$out[] = DoctorX_Hardening_Guard::plain( sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) );
		}
		$host = strtolower( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_HOST ) );
		if ( '' !== DoctorX_Hardening_Guard::plain( trim( $host, '[]' ) ) ) {
			$out[] = DoctorX_Hardening_Guard::plain( trim( $host, '[]' ) );
		} elseif ( self::is_name( $host ) ) {
			$found = self::lookup( $host );
			$out   = array_merge( $out, is_array( $found ) ? array_map( array( 'DoctorX_Hardening_Guard', 'plain' ), $found ) : array() );
		}
		return array_values( array_filter( $out ) );
	}

	/**
	 * Look a name up (its IPv4 and IPv6 addresses). The answer is kept for KEEP seconds for the whole network, so
	 * every site that lists the same name uses one lookup.
	 *
	 * @param string $name  Host name.
	 * @param bool   $fresh Ask again now (the list was just saved).
	 * @return string[]|false The addresses, false when the lookup failed.
	 */
	public static function lookup( $name, $fresh = false ) {
		$key = 'drxh_tn_' . md5( strtolower( (string) $name ) );
		$got = $fresh ? false : get_site_transient( $key );
		if ( is_array( $got ) && array_key_exists( 'found', $got ) ) {
			return $got['found'];
		}
		/**
		 * Look a trusted name up some other way (a check file's stand-in, or a resolver of your own).
		 *
		 * @param string[]|false|null $found Addresses, false for a failed lookup, null to use the server's resolver.
		 * @param string              $name  Host name.
		 */
		$found = apply_filters( 'doctorx_hardening_trusted_name_lookup', null, $name );
		if ( null === $found ) {
			$found = self::resolve( $name );
		}
		$found = is_array( $found ) ? array_values( array_map( 'strval', $found ) ) : false;
		set_site_transient( $key, array( 'found' => $found ), self::KEEP );
		return $found;
	}

	/**
	 * The server's own resolver: the IPv4 addresses, and the IPv6 addresses when the name has any.
	 *
	 * @param string $name Host name.
	 * @return string[]|false
	 */
	private static function resolve( $name ) {
		// IPv4: false, without a warning, when the name is unknown.
		$v4 = gethostbynamel( $name );
		$v6 = array();
		// IPv6: asked only when the name has an IPv6 record (checkdnsrr answers false without a warning otherwise).
		if ( function_exists( 'checkdnsrr' ) && function_exists( 'dns_get_record' ) && checkdnsrr( $name, 'AAAA' ) ) {
			foreach ( (array) dns_get_record( $name, DNS_AAAA ) as $rec ) {
				if ( is_array( $rec ) && isset( $rec['type'], $rec['ipv6'] ) && 'AAAA' === $rec['type'] ) {
					$v6[] = (string) $rec['ipv6'];
				}
			}
		}
		if ( ! is_array( $v4 ) && ! $v6 ) {
			return false;
		}
		return array_merge( is_array( $v4 ) ? $v4 : array(), $v6 );
	}

	/**
	 * Look every name up and keep what it points to: one IPv4 and one IPv6 address at most, each kind on its own.
	 *
	 * - A lookup that answers without an address of a kind keeps the last good one of that kind for a short grace
	 *   (GRACE: until the next scheduled lookup). When that one finds none either, the address is no longer trusted.
	 * - A lookup that fails (no answer at all) keeps the last good addresses for at most a day (STALE). After that they
	 *   are no longer trusted until a lookup answers again.
	 * Either way the address is taken out of the guard and, with "follow" ticked, out of the DoctorX trusted-address
	 * rule of the ticked zones, and the change is written to the activity record.
	 *
	 * @param bool $fresh Ask the resolver now, not the answer kept for the network (the list was just saved).
	 * @return array name => what happened (the state of that name).
	 */
	public static function refresh( $fresh = false ) {
		if ( class_exists( 'DoctorX_Hardening_Cloudflare' ) && DoctorX_Hardening_Cloudflare::follows() ) {
			DoctorX_Hardening_Cloudflare::first_read(); // Each followed zone once, before a change can follow there.
		}
		$names = self::names();
		$state = self::state();
		$new   = array();
		$now   = time();
		foreach ( $names as $name ) {
			$was   = isset( $state[ $name ] ) && is_array( $state[ $name ] ) ? $state[ $name ] : array();
			$entry = array_merge( array( 'ip' => '', 'ip6' => '', 'at' => 0, 'ok' => 0, 'tried' => 0, 'note' => '', 'note6' => '', 'seen' => '', 'was' => '', 'changed' => 0, 'cloudflare' => '', 'wait' => array(), 'lines' => array(), 'miss' => array(), 'dropped' => array() ), $was );
			$entry['tried'] = $now;
			$found = self::lookup( $name, (bool) $fresh );
			$list  = array();
			foreach ( is_array( $found ) ? $found : array() as $one ) {
				$one = DoctorX_Hardening_Guard::plain( $one );
				if ( '' !== $one ) {
					$list[] = false !== strpos( $one, ':' ) ? (string) inet_ntop( (string) inet_pton( $one ) ) : $one; // One way of writing each IPv6 address.
				}
			}
			$list          = array_values( array_unique( $list ) );
			$entry['seen'] = implode( ' ', array_slice( $list, 0, 4 ) );
			$events        = array(); // Each: kind key, old address, new address ('' when there is none).
			if ( false === $found || ! $list ) {
				$entry['note']  = 'failed';
				$entry['note6'] = '';
				$last           = max( (int) $entry['ok'], (int) $entry['at'] );
				if ( $last > 0 && $now - $last > self::STALE ) {
					foreach ( self::KINDS as $key ) {
						if ( '' !== (string) $entry[ $key ] ) {
							$events[]                 = array( $key, (string) $entry[ $key ], '' );
							$entry['dropped'][ $key ] = (string) $entry[ $key ];
							$entry[ $key ]            = '';
						}
					}
					$entry['miss'] = array();
					if ( $entry['dropped'] ) {
						$entry['note'] = 'stale';
					}
				}
			} else {
				$entry['ok'] = $now;
				foreach ( self::KINDS as $kind => $key ) {
					$note = 4 === $kind ? 'note' : 'note6';
					$mine = array_values(
						array_filter(
							$list,
							static function ( $a ) use ( $kind ) {
								return ( 6 === $kind ) === ( false !== strpos( $a, ':' ) );
							}
						)
					);
					if ( ! $mine ) {
						if ( '' === (string) $entry[ $key ] ) {
							$entry[ $note ] = empty( $entry['dropped'][ $key ] ) ? '' : 'dropped';
							continue;
						}
						// The name answers, but no longer has an address of this kind: kept for the grace, then dropped.
						$miss    = isset( $entry['miss'][ $key ] ) && is_array( $entry['miss'][ $key ] ) ? $entry['miss'][ $key ] : array( 0, $now );
						$miss[0] = (int) $miss[0] + 1;
						if ( $miss[0] >= 2 && $now - (int) $miss[1] >= self::GRACE ) {
							$events[]                 = array( $key, (string) $entry[ $key ], '' );
							$entry['dropped'][ $key ] = (string) $entry[ $key ];
							$entry[ $key ]            = '';
							$entry[ $note ]           = 'dropped';
							unset( $entry['miss'][ $key ] );
						} else {
							$entry['miss'][ $key ] = $miss;
							$entry[ $note ]        = 'gone';
						}
						continue;
					}
					unset( $entry['miss'][ $key ] );
					if ( count( $mine ) > 1 ) {
						$entry[ $note ] = 'many';
					} elseif ( '' !== self::why_not( $mine[0], true ) ) {
						$entry[ $note ] = self::why_not( $mine[0], true );
					} else {
						$entry[ $note ] = '';
						$entry['at']    = $now;
						$old            = (string) $entry[ $key ];
						if ( $old !== $mine[0] ) {
							$entry[ $key ] = $mine[0];
							if ( '' !== $old ) {
								$events[] = array( $key, $old, $mine[0] );
							} elseif ( ! empty( $entry['dropped'][ $key ] ) ) {
								$events[] = array( $key, '', $mine[0] ); // Back after it was dropped: put in again where it was taken out.
							}
						}
						unset( $entry['dropped'][ $key ] );
					}
				}
			}
			foreach ( $events as $ev ) {
				if ( '' !== $ev[1] ) {
					$entry['former']           = isset( $entry['former'] ) && is_array( $entry['former'] ) ? $entry['former'] : array();
					unset( $entry['former'][ $ev[1] ] );
					$entry['former'][ $ev[1] ] = $ev[0];
					$entry['former']           = array_slice( $entry['former'], -self::FORMER, null, true );
				}
				if ( '' !== $ev[2] ) {
					unset( $entry['former'][ $ev[2] ] ); // Its address again: not an old one.
				}
			}
			if ( $events ) {
				self::$now[ $name ] = $entry; // The guard and Cloudflare read the new addresses while the change is followed.
			}
			foreach ( $events as $ev ) {
				if ( '' !== $ev[1] && '' !== $ev[2] ) {
					$entry['was']     = $ev[1];
					$entry['changed'] = $now;
				}
				$entry['cloudflare'] = self::changed( $name, $ev[0], $ev[1], $ev[2], $entry );
			}
			if ( ! $events && $entry['wait'] ) {
				$said = self::try_again( $name, $entry );
				if ( '' !== $said ) {
					$entry['cloudflare'] = $said;
				}
			}
			$new[ $name ] = $entry;
		}
		self::$now = array();
		if ( $new !== $state ) {
			if ( $new ) {
				update_option( self::OPTION, $new, true );
			} else {
				delete_option( self::OPTION );
			}
		}
		return $new;
	}

	/**
	 * A name's address of one kind changed, was dropped or came back: follow it at Cloudflare when that is ticked, and
	 * write it in the activity record. A zone that still holds an older address (Cloudflare refused an earlier change)
	 * moves from that one. A zone that Cloudflare refuses now is noted in $entry['wait'] and tried again at the next
	 * lookup.
	 *
	 * @param string $name  Host name.
	 * @param string $key   ip or ip6.
	 * @param string $old   The address it pointed to ('' when it came back after it was dropped).
	 * @param string $new   The address it points to now ('' when it was dropped).
	 * @param array  $entry The name's state (its wait list changes).
	 * @return string What was done at Cloudflare, in plain words ('' when following is not ticked).
	 */
	private static function changed( $name, $key, $old, $new, array &$entry ) {
		$cf = '';
		if ( class_exists( 'DoctorX_Hardening_Cloudflare' ) ) {
			$wait = array();
			$held = array(); // Zones that wait with an older address of this kind, by that address.
			foreach ( (array) $entry['wait'] as $wk => $from ) {
				$part = explode( '|', (string) $wk, 2 );
				if ( isset( $part[1] ) && $key === $part[1] ) {
					$held[ (string) $from ][] = $part[0];
				} elseif ( isset( $part[1] ) ) {
					$wait[ $wk ] = (string) $from;
				}
			}
			$skip = array();
			foreach ( $held as $zids ) {
				$skip = array_merge( $skip, $zids );
			}
			$said   = array();
			$said[] = DoctorX_Hardening_Cloudflare::office_follow( $old, $new, null, $skip );
			foreach ( array_keys( DoctorX_Hardening_Cloudflare::$refused ) as $zid ) {
				$wait[ $zid . '|' . $key ] = $old;
			}
			foreach ( $held as $from => $zids ) {
				if ( (string) $from === $new ) {
					continue; // Those zones already hold the address they should.
				}
				$said[] = DoctorX_Hardening_Cloudflare::office_follow( (string) $from, $new, $zids );
				foreach ( array_keys( DoctorX_Hardening_Cloudflare::$refused ) as $zid ) {
					$wait[ $zid . '|' . $key ] = (string) $from;
				}
			}
			$entry['wait'] = $wait;
			$cf            = implode( ' ', array_filter( $said ) );
		}
		if ( '' === $new ) {
			$text = 'stale' === (string) $entry['note']
				? 'Trusted name {host_name}: no lookup has answered for more than a day, so its last address {old_address} is no longer trusted. {cloudflare}'
				: 'Trusted name {host_name} no longer has the address {old_address} (two lookups in a row found none of that kind), so it is no longer trusted. {cloudflare}';
		} elseif ( '' === $old ) {
			$text = 'Trusted name {host_name} points to {new_address} again, so that address is trusted again. {cloudflare}';
		} else {
			$text = 'Trusted name {host_name} now points to {new_address} (it was {old_address}). The sign-in guard trusts the new address only. {cloudflare}';
		}
		do_action(
			'doctorx_hardening_activity_log',
			$text,
			array(
				'host_name'   => $name,
				'old_address' => $old,
				'new_address' => $new,
				'cloudflare'  => '' !== $cf ? 'Cloudflare: ' . $cf : '',
				'_initiator'  => 'wp',
			),
			'notice',
			'DoctorXSignInGuard'
		);
		return $cf;
	}

	/**
	 * Cloudflare refused an earlier change on some zones: ask those zones again, from the address each still holds to
	 * the one the name has now ('' when it was dropped). A zone that is no longer asked (follow not ticked, the zone not
	 * ticked, a site set not to send, a rule changed in the dashboard) stops waiting. Only a zone that took the change is
	 * written to the activity record as changed.
	 *
	 * @param string $name  Host name.
	 * @param array  $entry The name's state (its wait list changes).
	 * @return string What was done, in plain words ('' when nothing was asked).
	 */
	private static function try_again( $name, array &$entry ) {
		if ( ! class_exists( 'DoctorX_Hardening_Cloudflare' ) ) {
			$entry['wait'] = array();
			return '';
		}
		$wait = array();
		$said = array();
		foreach ( (array) $entry['wait'] as $wk => $from ) {
			$part = explode( '|', (string) $wk, 2 );
			if ( ! isset( $part[1] ) || ! in_array( $part[1], self::KINDS, true ) ) {
				continue;
			}
			$zid  = $part[0];
			$from = (string) $from;
			$now  = (string) $entry[ $part[1] ];
			if ( $now === $from ) {
				continue;
			}
			$text   = DoctorX_Hardening_Cloudflare::office_follow( $from, $now, array( $zid ) );
			$said[] = $text;
			if ( isset( DoctorX_Hardening_Cloudflare::$refused[ $zid ] ) ) {
				$wait[ $wk ] = $from;
			} elseif ( isset( DoctorX_Hardening_Cloudflare::$changed[ $zid ] ) ) {
				do_action(
					'doctorx_hardening_activity_log',
					'' === $now
						? 'Trusted name {host_name}: the address {old_address} was taken out at Cloudflare on a second try. {cloudflare}'
						: ( '' === $from
							? 'Trusted name {host_name}: its address {new_address} was put in again at Cloudflare on a second try. {cloudflare}'
							: 'Trusted name {host_name}: its new address {new_address} was put in place of {old_address} at Cloudflare on a second try. {cloudflare}' ),
					array(
						'host_name'   => $name,
						'old_address' => $from,
						'new_address' => $now,
						'cloudflare'  => 'Cloudflare: ' . $text,
						'_initiator'  => 'wp',
					),
					'notice',
					'DoctorXSignInGuard'
				);
			}
		}
		$entry['wait'] = $wait;
		return implode( ' ', array_filter( $said ) );
	}

	/* ------------------------------------------------------------------ the schedule */

	/** Only when a name is on the list: the job and its 15-minute interval. */
	public static function init() {
		if ( ! self::names() ) {
			// A job left from a list changed without the form (WP-CLI, an import): stopped. The job list is already loaded.
			if ( wp_next_scheduled( self::HOOK ) ) {
				wp_clear_scheduled_hook( self::HOOK );
			}
			return;
		}
		add_filter( 'cron_schedules', array( __CLASS__, 'every' ) );
		add_action( self::HOOK, array( __CLASS__, 'refresh' ) );
		// On init: the interval's name is translated, and translations wait for init.
		add_action( 'init', array( __CLASS__, 'ensure' ) );
	}

	/** The job is scheduled (once). */
	public static function ensure() {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 15 * MINUTE_IN_SECONDS, self::EVERY, self::HOOK );
		}
	}

	/**
	 * The 15-minute interval.
	 *
	 * @param array $s Intervals.
	 * @return array
	 */
	public static function every( $s ) {
		// Another plugin can ask for the schedules before init, when translations may not load yet: the name stays
		// in English then (only that early request reads it).
		$s[ self::EVERY ] = array(
			'interval' => 900,
			'display'  => did_action( 'init' ) ? __( 'Every 15 minutes (DoctorX Hardening trusted names)', 'doctorx-hardening' ) : 'Every 15 minutes (DoctorX Hardening trusted names)',
		);
		return $s;
	}

	/** After the trusted list is saved: look the names up now, or stop the job and forget them when none is left. */
	public static function saved() {
		if ( self::names() ) {
			self::refresh( true );
			return;
		}
		wp_clear_scheduled_hook( self::HOOK );
		delete_option( self::OPTION );
	}

	/**
	 * A name's line for the screen.
	 *
	 * @param string $name Name.
	 * @return string
	 */
	public static function words( $name ) {
		$st = self::state();
		$e  = isset( $st[ $name ] ) && is_array( $st[ $name ] ) ? $st[ $name ] : array();
		if ( ! $e ) {
			/* translators: %s: host name */
			return sprintf( __( '%s: not looked up yet. Until it is, it makes no address trusted.', 'doctorx-hardening' ), $name );
		}
		$ips = array_values( array_filter( array( (string) ( $e['ip'] ?? '' ), (string) ( $e['ip6'] ?? '' ) ) ) );
		// Joins two internet addresses (its own line, so no note for translators of another text is attached to it).
		$and = ' ' . __( 'and', 'doctorx-hardening' ) . ' ';
		if ( $ips ) {
			/* translators: 1: host name, 2: one internet address, or two joined by "and", 3: how long ago */
			$out = sprintf( __( '%1$s points to %2$s, which is trusted now (last looked up: %3$s).', 'doctorx-hardening' ), $name, implode( $and, $ips ), DoctorX_Hardening_Two_Step::when_words( (int) $e['at'] ) );
		} else {
			/* translators: %s: host name */
			$out = sprintf( __( '%s has no good address now, so it makes no address trusted.', 'doctorx-hardening' ), $name );
		}
		$why = array(
			'failed'   => __( 'The last lookup failed or found no address.', 'doctorx-hardening' ),
			'gone'     => __( 'The last lookup found no address of this kind.', 'doctorx-hardening' ),
			'many'     => __( 'The last lookup found more than one address, and a name may make only one address of each kind trusted.', 'doctorx-hardening' ),
			'private'  => __( 'The last lookup found a private address, which is not trusted from a name.', 'doctorx-hardening' ),
			'reserved' => __( 'The last lookup found a reserved address, which is not trusted from a name.', 'doctorx-hardening' ),
			'shared'   => __( 'The last lookup found an address that many people share (one of Cloudflare\'s or this website\'s own), which is not trusted from a name.', 'doctorx-hardening' ),
		);
		$told    = false;
		$dropped = isset( $e['dropped'] ) && is_array( $e['dropped'] ) ? $e['dropped'] : array();
		if ( 'stale' === (string) ( $e['note'] ?? '' ) && $dropped ) {
			/* translators: %s: one internet address, or two joined by "and" */
			$out .= ' ' . sprintf( __( 'No lookup has answered for more than a day, so its last address %s is no longer trusted. It is trusted again when a lookup finds it.', 'doctorx-hardening' ), implode( $and, array_values( $dropped ) ) );
			$told  = true;
		}
		foreach ( array( 'note' => 'ip', 'note6' => 'ip6' ) as $nk => $key ) {
			$note = (string) ( $e[ $nk ] ?? '' );
			$ip   = (string) ( $e[ $key ] ?? '' );
			$kind = 'ip' === $key ? __( 'IPv4', 'doctorx-hardening' ) : __( 'IPv6', 'doctorx-hardening' );
			if ( 'dropped' === $note && ! empty( $dropped[ $key ] ) ) {
				/* translators: %s: internet address */
				$out .= ' ' . $kind . ': ' . sprintf( __( 'Two lookups in a row found no address of this kind, so %s is no longer trusted.', 'doctorx-hardening' ), (string) $dropped[ $key ] );
				continue;
			}
			if ( ! isset( $why[ $note ] ) ) {
				continue;
			}
			$out .= ' ' . ( 'failed' === $note ? '' : $kind . ': ' ) . $why[ $note ] . ( 'failed' !== $note && 'gone' !== $note && '' !== (string) $e['seen'] ? ' (' . $e['seen'] . ')' : '' );
			if ( 'failed' === $note && $ips ) {
				/* translators: %s: one internet address, or two joined by "and" */
				$out .= ' ' . sprintf( __( 'The last good address, %s, is kept.', 'doctorx-hardening' ), implode( $and, $ips ) ) . ' ' . __( 'While lookups fail, it is kept for a day at most.', 'doctorx-hardening' );
			} elseif ( 'gone' === $note && '' !== $ip ) {
				/* translators: %s: internet address */
				$out .= ' ' . sprintf( __( 'The last good address, %s, is kept until the next lookup. If that one finds none either, it is no longer trusted.', 'doctorx-hardening' ), $ip );
			} elseif ( '' !== $ip ) {
				/* translators: %s: one internet address, or two joined by "and" */
				$out .= ' ' . sprintf( __( 'The last good address, %s, is kept.', 'doctorx-hardening' ), $ip );
			} elseif ( ! $ips && ! $told ) {
				$out .= ' ' . __( 'Nothing is trusted from it until a lookup finds one public address.', 'doctorx-hardening' );
				$told = true;
			}
		}
		if ( ! empty( $e['changed'] ) ) {
			$now  = (string) ( $e[ false !== strpos( (string) $e['was'], ':' ) ? 'ip6' : 'ip' ] ?? '' );
			/* translators: 1: old address, 2: new address, 3: how long ago */
			$out .= ' ' . sprintf( __( 'It changed from %1$s to %2$s (%3$s). The old address is no longer trusted.', 'doctorx-hardening' ), (string) $e['was'], $now, DoctorX_Hardening_Two_Step::when_words( (int) $e['changed'] ) );
			if ( '' !== (string) $e['cloudflare'] ) {
				$out .= ' ' . __( 'Cloudflare:', 'doctorx-hardening' ) . ' ' . (string) $e['cloudflare'];
			}
		}
		if ( ! empty( $e['wait'] ) ) {
			$out .= ' ' . __( 'Cloudflare refused the change on a zone. It is asked again at a later lookup.', 'doctorx-hardening' );
		}
		return $out;
	}

	/* ------------------------------------------------------------------ the server lines */

	/**
	 * The names whose address changed, or is no longer trusted, after the server lines were last shown or copied.
	 *
	 * @return array[] name, old, new ('' when the address is no longer trusted).
	 */
	public static function lines_due() {
		$out = array();
		foreach ( self::state() as $name => $e ) {
			foreach ( self::KINDS as $key ) {
				$had = (string) ( $e['lines'][ $key ] ?? '' );
				$now = (string) ( $e[ $key ] ?? '' );
				if ( '' !== $had && $had !== $now ) {
					$out[] = array( 'name' => (string) $name, 'old' => $had, 'new' => $now );
				}
			}
		}
		return $out;
	}

	/** The server lines were shown: a name's address shown for the first time is noted. */
	public static function lines_shown() {
		self::lines_note( false );
	}

	/** The server lines were downloaded or marked as copied: every name's address now is noted. */
	public static function lines_copied() {
		self::lines_note( true );
	}

	/**
	 * Note the addresses that are in the server lines.
	 *
	 * @param bool $all Every address (copied), or only those not noted yet (shown).
	 */
	private static function lines_note( $all ) {
		$st  = self::state();
		$was = $st;
		foreach ( $st as $name => $e ) {
			foreach ( self::KINDS as $key ) {
				$now = (string) ( $e[ $key ] ?? '' );
				if ( $all && '' === $now ) {
					unset( $st[ $name ]['lines'][ $key ] ); // Copied without it: the lines no longer hold it.
				} elseif ( '' !== $now && ( $all || '' === (string) ( $e['lines'][ $key ] ?? '' ) ) ) {
					$st[ $name ]['lines'][ $key ] = $now;
				}
			}
		}
		if ( $st !== $was ) {
			update_option( self::OPTION, $st, true );
		}
	}
}
