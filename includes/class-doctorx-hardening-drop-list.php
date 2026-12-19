<?php
/**
 * The Spamhaus DROP list ("Don't Route Or Peer"): networks taken over by criminals, which carry no honest traffic.
 * Off until switched on (Hardening, Firewall). When on, this website downloads the list itself from spamhaus.org at
 * most once a day, keeps it with its date and copyright line as Spamhaus asks, and the firewall refuses requests from
 * those networks. Nothing is sent to Spamhaus but the download request itself.
 *
 * The list is never passed on: each website fetches its own copy (Spamhaus's terms grant no licence to share it).
 * A copy older than ten days is no longer used, because a network can leave the list. Private, shared and reserved
 * ranges in a download are dropped, and the site owner's own and trusted addresses are never refused by it.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Drop_List {

	/** Settings and the last download: on, at, tried, count, date, copyright, error. */
	const OPTION = 'doctorx_hardening_drop';

	/** The list itself (not loaded with the other settings): v4 => [[start, end], ...], v6 => [[hex, bits], ...]. */
	const DATA = 'doctorx_hardening_drop_data';

	const HOOK = 'doctorx_hardening_drop_fetch';

	/** Spamhaus asks for no more than one download a day; a failed try also waits this long. */
	const EVERY = 86400;

	/** A copy older than this is not used. */
	const STALE = 864000;

	/** The most networks kept (the list holds about 1,800). */
	const MAX = 10000;

	const URLS = array(
		'v4' => 'https://www.spamhaus.org/drop/drop_v4.json',
		'v6' => 'https://www.spamhaus.org/drop/drop_v6.json',
	);

	const TERMS = 'https://www.spamhaus.org/blocklists/drop-fair-use-policy/';

	public static function init() {
		add_action( self::HOOK, array( __CLASS__, 'fetch' ) );
		add_action( 'init', array( __CLASS__, 'schedule' ) );
	}

	/** @return array */
	public static function state() {
		$s = get_option( self::OPTION, array() );
		return is_array( $s ) ? $s : array();
	}

	public static function on() {
		$s = self::state();
		return ! empty( $s['on'] );
	}

	/** Switch it on or off. On fetches soon (or keeps the copy when it is less than a day old); off forgets the list. */
	public static function set( $on ) {
		$s       = self::state();
		$s['on'] = (bool) $on;
		update_option( self::OPTION, $s, false );
		if ( ! $on ) {
			delete_option( self::DATA );
			wp_clear_scheduled_hook( self::HOOK );
			return;
		}
		self::schedule();
	}

	/** One daily event at a minute of the day that differs per website, so they do not all ask at once. */
	public static function schedule() {
		if ( ! self::on() ) {
			if ( wp_next_scheduled( self::HOOK ) ) {
				wp_clear_scheduled_hook( self::HOOK );
			}
			return;
		}
		if ( wp_next_scheduled( self::HOOK ) ) {
			return;
		}
		$s     = self::state();
		$tried = isset( $s['tried'] ) ? (int) $s['tried'] : 0;
		$spread = absint( crc32( (string) home_url() ) ) % 3600;
		$when   = max( time() + 60 + $spread % 600, $tried + self::EVERY + $spread );
		wp_schedule_event( $when, 'daily', self::HOOK );
	}

	/**
	 * Download both lists. Only one try a day; a list that does not look right is not kept and the copy before stays.
	 *
	 * @return true|WP_Error
	 */
	public static function fetch() {
		$s = self::state();
		if ( empty( $s['on'] ) ) {
			return new WP_Error( 'drxh_drop', __( 'The DROP list is switched off.', 'doctorx-hardening' ) );
		}
		if ( isset( $s['tried'] ) && time() - (int) $s['tried'] < self::EVERY - 600 ) {
			return new WP_Error( 'drxh_drop', __( 'The DROP list was asked for less than a day ago, so it is not asked for again yet.', 'doctorx-hardening' ) );
		}
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return self::failed( $s, __( 'This website is set up not to reach outside services, so the DROP list was not downloaded.', 'doctorx-hardening' ) );
		}
		$s['tried'] = time();
		update_option( self::OPTION, $s, false );
		$got  = array( 'v4' => array(), 'v6' => array() );
		$meta = array();
		foreach ( self::URLS as $kind => $url ) {
			$res = wp_safe_remote_get(
				$url,
				array(
					'timeout'             => 15,
					'redirection'         => 1,
					'limit_response_size' => 4194304,
					'user-agent'          => 'DoctorX-Hardening/' . DOCTORX_HARDENING_VERSION,
				)
			);
			if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
				return self::failed( $s, __( 'The DROP list could not be downloaded just now. The copy before is kept.', 'doctorx-hardening' ) );
			}
			$parsed = self::parse( (string) wp_remote_retrieve_body( $res ), $kind );
			if ( is_wp_error( $parsed ) ) {
				return self::failed( $s, $parsed->get_error_message() );
			}
			$got[ $kind ] = $parsed['ranges'];
			$meta         = $parsed['meta'] ? $parsed['meta'] : $meta;
		}
		if ( count( $got['v4'] ) < 100 ) {
			return self::failed( $s, __( 'The DROP list that came back was far shorter than usual, so it was not kept. The copy before is kept.', 'doctorx-hardening' ) );
		}
		$data = array(
			'v4' => self::merge_v4( $got['v4'] ),
			'v6' => $got['v6'],
		);
		update_option( self::DATA, $data, false );
		$s['at']        = time();
		$s['count']     = count( $got['v4'] ) + count( $got['v6'] );
		$s['date']      = isset( $meta['timestamp'] ) ? (int) $meta['timestamp'] : time();
		$s['copyright'] = isset( $meta['copyright'] ) ? sanitize_text_field( (string) $meta['copyright'] ) : '';
		unset( $s['error'] );
		update_option( self::OPTION, $s, false );
		/** Fires when a new DROP list is kept (the firewall writes its early file again). */
		do_action( 'doctorx_hardening_drop_updated' );
		return true;
	}

	private static function failed( $s, $why ) {
		$s['error'] = array(
			'at'   => time(),
			'what' => (string) $why,
		);
		update_option( self::OPTION, $s, false );
		return new WP_Error( 'drxh_drop', $why );
	}

	/**
	 * One downloaded file (a JSON object per line, the last one the date and copyright) to ranges.
	 *
	 * @param string $body The file.
	 * @param string $kind v4 or v6.
	 * @return array|WP_Error ranges (v4: [start, end]; v6: [hex prefix, bits]) and meta.
	 */
	public static function parse( $body, $kind ) {
		$ranges = array();
		$meta   = array();
		$bad    = 0;
		foreach ( preg_split( '/\r?\n/', $body ) as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			$row = json_decode( $line, true );
			if ( ! is_array( $row ) ) {
				++$bad;
				continue;
			}
			if ( isset( $row['type'] ) && 'metadata' === $row['type'] ) {
				$meta = $row;
				continue;
			}
			$r = isset( $row['cidr'] ) ? self::range( (string) $row['cidr'], $kind ) : null;
			if ( null === $r ) {
				++$bad;
				continue;
			}
			if ( $r ) {
				$ranges[] = $r;
			}
			if ( count( $ranges ) > self::MAX ) {
				return new WP_Error( 'drxh_drop', __( 'The DROP list that came back was far longer than usual, so it was not kept. The copy before is kept.', 'doctorx-hardening' ) );
			}
		}
		if ( $bad > 20 ) {
			return new WP_Error( 'drxh_drop', __( 'The DROP list that came back did not look right, so it was not kept. The copy before is kept.', 'doctorx-hardening' ) );
		}
		return array(
			'ranges' => $ranges,
			'meta'   => $meta,
		);
	}

	/**
	 * A network written as address/bits, checked. null: not a network of this kind. false: a network never refused
	 * (private, shared or reserved, or one that holds such a range, or wider than a /8 or a /19 of IPv6).
	 *
	 * @param string $cidr Network.
	 * @param string $kind v4 or v6.
	 * @return array|false|null
	 */
	public static function range( $cidr, $kind ) {
		$parts = explode( '/', trim( $cidr ), 2 );
		if ( 2 !== count( $parts ) || ! ctype_digit( $parts[1] ) ) {
			return null;
		}
		$v6  = 'v6' === $kind;
		$ok  = filter_var( $parts[0], FILTER_VALIDATE_IP, $v6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4 );
		$max = $v6 ? 128 : 32;
		$len = (int) $parts[1];
		if ( false === $ok || $len > $max ) {
			return null;
		}
		if ( $len < ( $v6 ? 19 : 8 ) ) {
			return false;
		}
		foreach ( preg_split( '/\s+/', DoctorX_Hardening_Guard::NOT_PUBLIC, -1, PREG_SPLIT_NO_EMPTY ) as $bad ) {
			$b = explode( '/', $bad, 2 );
			if ( DoctorX_Hardening_Guard::in_list( $parts[0], $bad ) || DoctorX_Hardening_Guard::in_list( $b[0], $cidr ) ) {
				return false;
			}
		}
		$bin = inet_pton( $parts[0] );
		if ( false === $bin ) {
			return null;
		}
		if ( $v6 ) {
			return array( bin2hex( self::mask( $bin, $len ) ), $len );
		}
		$start = (int) sprintf( '%u', ip2long( $parts[0] ) );
		$size  = 2 ** ( 32 - $len );
		$start = $start - ( $start % $size );
		return array( $start, $start + $size - 1 );
	}

	private static function mask( $bin, $len ) {
		$out = '';
		for ( $i = 0; $i < strlen( $bin ); $i++ ) {
			$bits = max( 0, min( 8, $len - 8 * $i ) );
			$out .= chr( ord( $bin[ $i ] ) & ( 0xFF << ( 8 - $bits ) ) & 0xFF );
		}
		return $out;
	}

	/** Sorted, with overlapping and touching ranges joined, so one lookup is a binary search. */
	public static function merge_v4( $ranges ) {
		usort(
			$ranges,
			static function ( $a, $b ) {
				return $a[0] <=> $b[0];
			}
		);
		$out = array();
		foreach ( $ranges as $r ) {
			$n = count( $out );
			if ( $n && $r[0] <= $out[ $n - 1 ][1] + 1 ) {
				$out[ $n - 1 ][1] = max( $out[ $n - 1 ][1], $r[1] );
			} else {
				$out[] = array( (int) $r[0], (int) $r[1] );
			}
		}
		return $out;
	}

	/**
	 * The list as the firewall uses it: empty when off, never downloaded, or older than ten days.
	 *
	 * @return array v4, v6.
	 */
	public static function data() {
		$s = self::state();
		if ( empty( $s['on'] ) || empty( $s['at'] ) || time() - (int) $s['at'] > self::STALE ) {
			return array(
				'v4' => array(),
				'v6' => array(),
			);
		}
		$d = get_option( self::DATA, array() );
		return array(
			'v4' => isset( $d['v4'] ) && is_array( $d['v4'] ) ? $d['v4'] : array(),
			'v6' => isset( $d['v6'] ) && is_array( $d['v6'] ) ? $d['v6'] : array(),
		);
	}

	/**
	 * Whether an address is in the list. Needs no WordPress, so the early firewall file can call it with the data it
	 * was given.
	 *
	 * @param string $ip   Address.
	 * @param array  $data As data() gives it.
	 * @return bool
	 */
	public static function has( $ip, $data ) {
		$ip = (string) $ip;
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return false;
		}
		if ( 4 === strlen( $bin ) ) {
			$n  = (int) sprintf( '%u', ip2long( $ip ) );
			$v4 = isset( $data['v4'] ) ? $data['v4'] : array();
			$lo = 0;
			$hi = count( $v4 ) - 1;
			while ( $lo <= $hi ) {
				$mid = ( $lo + $hi ) >> 1;
				if ( $n < $v4[ $mid ][0] ) {
					$hi = $mid - 1;
				} elseif ( $n > $v4[ $mid ][1] ) {
					$lo = $mid + 1;
				} else {
					return true;
				}
			}
			return false;
		}
		foreach ( isset( $data['v6'] ) ? $data['v6'] : array() as $r ) {
			if ( bin2hex( self::mask( $bin, (int) $r[1] ) ) === $r[0] ) {
				return true;
			}
		}
		return false;
	}
}
