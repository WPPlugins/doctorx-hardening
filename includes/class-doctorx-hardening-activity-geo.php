<?php
/**
 * Where an address is (Simple History's IP info and Premium's login map), looked up only the way the owner chose:
 *
 *   - nowhere (the default): nothing is looked up, nothing leaves the server;
 *   - mmdb: a MaxMind-format database file on this server (GeoLite2 City / Country / ASN, DB-IP Lite, IPinfo's
 *     free mmdb), read here by a small reader (no outside call);
 *   - ipinfo: ipinfo.io, with the owner's own token, only when an administrator opens an address.
 *   Reverse DNS (the address's host name) is asked only when switched on, and only when somebody opens an address.
 *
 * Answers are kept for a week (transients). Masked addresses (192.0.2.x) cannot be looked up.
 *
 * The map on History insights is drawn here as a plain SVG world (no tiles, nothing loaded); with a Google Maps key
 * the owner kept, a Google static map is fetched by the server (the key never reaches the browser).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Geo {

	/**
	 * What is known about an address.
	 *
	 * @param string $ip      Address (whole).
	 * @param bool   $opened  Somebody opened it now (only then may ipinfo.io and reverse DNS be asked).
	 * @return array country, country_code, region, city, lat, lon, org, hostname, source; empty when nothing.
	 */
	public static function lookup( $ip, $opened = false ) {
		$ip = trim( (string) $ip );
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return array();
		}
		$s    = DoctorX_Hardening_Activity::settings();
		$mmdb = 'mmdb' === $s['geo'] && '' !== (string) $s['geo_mmdb'];
		// Nothing can be known (no way to place addresses chosen, and no reverse DNS of an opened address): no query and
		// nothing written (review 2: the map on History insights read and wrote 300 transients at each view).
		if ( '' === (string) $s['geo'] && ! ( $opened && ! empty( $s['geo_dns'] ) ) ) {
			return array();
		}
		$key  = 'drxh_activity_geo_' . md5( $ip . '|' . $s['geo'] );
		$have = get_transient( $key );
		if ( ! $mmdb && ! $opened ) {
			return is_array( $have ) ? $have : array(); // Only what was looked up when somebody opened the address.
		}
		if ( is_array( $have ) && ( ! $opened || ! empty( $have['_opened'] ) ) ) {
			return $have;
		}
		$out = array();
		if ( 'mmdb' === $s['geo'] && '' !== (string) $s['geo_mmdb'] ) {
			$rec = self::mmdb_lookup( (string) $s['geo_mmdb'], $ip );
			if ( is_array( $rec ) ) {
				$out = self::from_mmdb( $rec );
			}
		} elseif ( 'ipinfo' === $s['geo'] && $opened && DoctorX_Hardening_Activity_Forward::may_send() ) { // Not on a website set up not to send (review 2).
			$token = DoctorX_Hardening_Activity_Vault::get( 'geo:ipinfo' );
			if ( '' !== $token && ! self::is_private( $ip ) ) {
				$res = wp_remote_get( 'https://ipinfo.io/' . rawurlencode( $ip ) . '/json', array( 'timeout' => 5, 'redirection' => 0, 'sslverify' => true, 'headers' => array( 'Authorization' => 'Bearer ' . $token, 'Accept' => 'application/json', 'X-DRX-Activity' => '1' ) ) );
				if ( ! is_wp_error( $res ) && 200 === (int) wp_remote_retrieve_response_code( $res ) ) {
					$j = json_decode( (string) wp_remote_retrieve_body( $res ), true );
					if ( is_array( $j ) ) {
						$loc = isset( $j['loc'] ) ? explode( ',', (string) $j['loc'] ) : array();
						$out = array(
							'country'      => isset( $j['country'] ) ? (string) $j['country'] : '',
							'country_code' => isset( $j['country'] ) ? (string) $j['country'] : '',
							'region'       => isset( $j['region'] ) ? (string) $j['region'] : '',
							'city'         => isset( $j['city'] ) ? (string) $j['city'] : '',
							'lat'          => isset( $loc[0] ) ? (float) $loc[0] : null,
							'lon'          => isset( $loc[1] ) ? (float) $loc[1] : null,
							'org'          => isset( $j['org'] ) ? (string) $j['org'] : '',
							'hostname'     => isset( $j['hostname'] ) ? (string) $j['hostname'] : '',
							'source'       => 'ipinfo.io',
						);
					}
				}
			}
		}
		if ( $opened && ! empty( $s['geo_dns'] ) && empty( $out['hostname'] ) && DoctorX_Hardening_Activity_Forward::may_send() ) {
			/**
			 * The host name of an address (reverse DNS). Tests answer it themselves.
			 *
			 * @param string|null $name Null: ask the system's resolver.
			 * @param string      $ip   Address.
			 */
			$name = apply_filters( 'doctorx_hardening_activity_reverse_dns', null, $ip );
			if ( null === $name ) {
				$name = gethostbyaddr( $ip );
			}
			if ( is_string( $name ) && $name !== $ip && '' !== $name ) {
				$out['hostname'] = $name;
				$out['source']   = isset( $out['source'] ) ? $out['source'] : 'dns';
			}
		}
		if ( ! $out && $opened && in_array( $s['geo'], array( 'ipinfo' ), true ) && ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return array(); // Not asked (a website set up not to send): nothing is kept, so it is asked once sending is allowed.
		}
		if ( $out ) {
			$out = DoctorX_Hardening_Activity::clean_deep( $out );
		}
		$out['_opened'] = $opened ? 1 : ( is_array( $have ) && ! empty( $have['_opened'] ) ? 1 : 0 );
		set_transient( $key, $out, WEEK_IN_SECONDS );
		return $out;
	}

	/** @return bool A private or reserved address (never sent anywhere). */
	public static function is_private( $ip ) {
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/** GeoLite2 / DB-IP record into the plain fields. */
	private static function from_mmdb( array $r ) {
		$name = static function ( $x ) {
			if ( ! is_array( $x ) || empty( $x['names'] ) || ! is_array( $x['names'] ) ) {
				return '';
			}
			return isset( $x['names']['en'] ) ? (string) $x['names']['en'] : (string) reset( $x['names'] );
		};
		$out = array(
			'country'      => isset( $r['country'] ) ? $name( $r['country'] ) : '',
			'country_code' => isset( $r['country']['iso_code'] ) ? (string) $r['country']['iso_code'] : ( isset( $r['country_code'] ) ? (string) $r['country_code'] : '' ),
			'region'       => isset( $r['subdivisions'][0] ) ? $name( $r['subdivisions'][0] ) : '',
			'city'         => isset( $r['city'] ) ? $name( $r['city'] ) : '',
			'lat'          => isset( $r['location']['latitude'] ) ? (float) $r['location']['latitude'] : null,
			'lon'          => isset( $r['location']['longitude'] ) ? (float) $r['location']['longitude'] : null,
			'org'          => isset( $r['autonomous_system_organization'] ) ? (string) $r['autonomous_system_organization'] : ( isset( $r['as_name'] ) ? (string) $r['as_name'] : '' ),
			'source'       => 'mmdb',
		);
		if ( '' === $out['country'] && isset( $r['country_name'] ) ) {
			$out['country'] = (string) $r['country_name'];
		}
		return $out;
	}

	/* ------------------------------------------------------------------ the MaxMind DB reader */

	/**
	 * Look an address up in a MaxMind DB file (format 2.0). Reads only the bytes it needs.
	 *
	 * @param string $file      Path.
	 * @param string $ip        Address.
	 * @param bool   $meta_only Only the file's own description (its metadata, with the file's size as "file_size"), for
	 *                          a check of a file before it is used (0.15.0).
	 * @return array|null The record (or the metadata), or null.
	 */
	public static function mmdb_lookup( $file, $ip, $meta_only = false ) {
		static $meta_cache = array();
		if ( ! is_readable( $file ) || ! is_file( $file ) ) {
			return null;
		}
		$fh = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( ! $fh ) {
			return null;
		}
		try {
			$size = filesize( $file );
			$ck   = $file . '|' . $size . '|' . filemtime( $file );
			if ( ! isset( $meta_cache[ $ck ] ) ) {
				$meta_cache[ $ck ] = self::mmdb_meta( $fh, $size );
			}
			$meta = $meta_cache[ $ck ];
			if ( ! $meta ) {
				return null;
			}
			if ( $meta_only ) {
				return array_merge( $meta, array( 'file_size' => (int) $size ) );
			}
			$nodes = (int) $meta['node_count'];
			$rs    = (int) $meta['record_size'];
			$tree  = (int) ( $rs * 2 / 8 ) * $nodes;
			$bin   = inet_pton( $ip );
			if ( false === $bin ) {
				return null;
			}
			$bits = strlen( $bin ) * 8;
			$node = 0;
			if ( 4 === strlen( $bin ) && 6 === (int) $meta['ip_version'] ) {
				// IPv4 inside an IPv6 tree: the ::/96 part first (96 zero bits).
				for ( $i = 0; $i < 96 && $node < $nodes; $i++ ) {
					$node = self::mmdb_record( $fh, $node, 0, $rs );
				}
			} elseif ( 16 === strlen( $bin ) && 4 === (int) $meta['ip_version'] ) {
				return null;
			}
			for ( $i = 0; $i < $bits && $node < $nodes; $i++ ) {
				$bit  = ( ord( $bin[ $i >> 3 ] ) >> ( 7 - ( $i & 7 ) ) ) & 1;
				$node = self::mmdb_record( $fh, $node, $bit, $rs );
			}
			if ( $node <= $nodes ) {
				return null; // Not found ($node === $nodes) or the tree is damaged.
			}
			$data_start = $tree + 16;
			$off        = $data_start + ( $node - $nodes - 16 );
			$v          = self::mmdb_decode( $fh, $off, $data_start );
			return is_array( $v[0] ) ? $v[0] : null;
		} catch ( Exception $e ) {
			return null;
		} finally {
			fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
	}

	/** The metadata map at the end of the file (after "\xAB\xCD\xEFMaxMind.com"). */
	private static function mmdb_meta( $fh, $size ) {
		$marker = "\xAB\xCD\xEFMaxMind.com";
		$len    = (int) min( $size, 128 * 1024 );
		fseek( $fh, $size - $len );
		$tail = (string) fread( $fh, $len ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$pos  = strrpos( $tail, $marker );
		if ( false === $pos ) {
			return null;
		}
		$start = $size - $len + $pos + strlen( $marker );
		$v     = self::mmdb_decode( $fh, $start, $start );
		$m     = $v[0];
		if ( ! is_array( $m ) || empty( $m['node_count'] ) || ! in_array( (int) ( isset( $m['record_size'] ) ? $m['record_size'] : 0 ), array( 24, 28, 32 ), true ) ) {
			return null;
		}
		return $m;
	}

	/** One record (left = 0, right = 1) of a node. */
	private static function mmdb_record( $fh, $node, $bit, $rs ) {
		$bytes = (int) ( $rs * 2 / 8 );
		fseek( $fh, $node * $bytes );
		$b = (string) fread( $fh, $bytes ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( strlen( $b ) !== $bytes ) {
			throw new Exception( 'short read' );
		}
		if ( 24 === $rs ) {
			$p = $bit ? substr( $b, 3, 3 ) : substr( $b, 0, 3 );
			return ( ord( $p[0] ) << 16 ) | ( ord( $p[1] ) << 8 ) | ord( $p[2] );
		}
		if ( 28 === $rs ) {
			if ( $bit ) {
				return ( ( ord( $b[3] ) & 0x0F ) << 24 ) | ( ord( $b[4] ) << 16 ) | ( ord( $b[5] ) << 8 ) | ord( $b[6] );
			}
			return ( ( ord( $b[3] ) & 0xF0 ) << 20 ) | ( ord( $b[0] ) << 16 ) | ( ord( $b[1] ) << 8 ) | ord( $b[2] );
		}
		$p = $bit ? substr( $b, 4, 4 ) : substr( $b, 0, 4 );
		$u = unpack( 'N', $p );
		return (int) $u[1];
	}

	/**
	 * Decode one value of the data section.
	 *
	 * @param resource $fh    File.
	 * @param int      $off   Where it starts (absolute).
	 * @param int      $base  Where the data section starts (pointers are counted from it).
	 * @param int      $depth Nesting (a damaged file must not loop).
	 * @return array [ value, offset after it ]
	 */
	private static function mmdb_decode( $fh, $off, $base, $depth = 0 ) {
		if ( $depth > 32 ) {
			throw new Exception( 'too deep' );
		}
		$rd   = static function ( $at, $n ) use ( $fh ) {
			if ( $n <= 0 ) {
				return '';
			}
			fseek( $fh, $at );
			$s = (string) fread( $fh, $n ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( strlen( $s ) !== $n ) {
				throw new Exception( 'short read' );
			}
			return $s;
		};
		$ctrl = ord( $rd( $off, 1 ) );
		++$off;
		$type = $ctrl >> 5;
		if ( 1 === $type ) { // Pointer.
			$ss  = ( $ctrl >> 3 ) & 3;
			$vvv = $ctrl & 7;
			$b   = $rd( $off, $ss + 1 );
			$off += $ss + 1;
			$n    = 0;
			foreach ( str_split( $b ) as $c ) {
				$n = ( $n << 8 ) | ord( $c );
			}
			if ( 0 === $ss ) {
				$p = ( $vvv << 8 ) | $n;
			} elseif ( 1 === $ss ) {
				$p = ( ( $vvv << 16 ) | $n ) + 2048;
			} elseif ( 2 === $ss ) {
				$p = ( ( $vvv << 24 ) | $n ) + 526336;
			} else {
				$p = $n;
			}
			$v = self::mmdb_decode( $fh, $base + $p, $base, $depth + 1 );
			return array( $v[0], $off );
		}
		if ( 0 === $type ) {
			$type = 7 + ord( $rd( $off, 1 ) );
			++$off;
		}
		$size = $ctrl & 0x1F;
		if ( $size >= 29 ) {
			$extra = $size - 28;
			$b     = $rd( $off, $extra );
			$off  += $extra;
			$n     = 0;
			foreach ( str_split( $b ) as $c ) {
				$n = ( $n << 8 ) | ord( $c );
			}
			$size = 29 === $size ? 29 + $n : ( 30 === $size ? 285 + $n : 65821 + $n );
		}
		switch ( $type ) {
			case 2: // UTF-8 string.
				return array( $rd( $off, $size ), $off + $size );
			case 3: // Double.
				$u = unpack( 'E', $rd( $off, 8 ) );
				return array( (float) $u[1], $off + 8 );
			case 4: // Bytes.
				return array( $rd( $off, $size ), $off + $size );
			case 5: // Unsigned 16.
			case 6: // Unsigned 32.
			case 9: // Unsigned 64.
			case 10: // Unsigned 128.
				$n = 0;
				foreach ( str_split( $rd( $off, $size ) ) as $c ) {
					$n = $n * 256 + ord( $c );
				}
				return array( $n, $off + $size );
			case 8: // Signed 32.
				$b = str_pad( $rd( $off, $size ), 4, "\0", STR_PAD_LEFT );
				$u = unpack( 'N', $b );
				$n = (int) $u[1];
				return array( $n >= 0x80000000 ? $n - 0x100000000 : $n, $off + $size );
			case 7: // Map.
				$out = array();
				for ( $i = 0; $i < $size; $i++ ) {
					$k   = self::mmdb_decode( $fh, $off, $base, $depth + 1 );
					$v   = self::mmdb_decode( $fh, $k[1], $base, $depth + 1 );
					$off = $v[1];
					$out[ (string) $k[0] ] = $v[0];
				}
				return array( $out, $off );
			case 11: // Array.
				$out = array();
				for ( $i = 0; $i < $size; $i++ ) {
					$v     = self::mmdb_decode( $fh, $off, $base, $depth + 1 );
					$off   = $v[1];
					$out[] = $v[0];
				}
				return array( $out, $off );
			case 14: // Boolean.
				return array( 0 !== $size, $off );
			case 15: // Float.
				$u = unpack( 'G', $rd( $off, 4 ) );
				return array( (float) $u[1], $off + 4 );
		}
		throw new Exception( 'unknown type' );
	}

	/* ------------------------------------------------------------------ the map */

	/**
	 * Places of failed and good sign-ins in a period (only addresses whose place is known without asking outside:
	 * the mmdb file, or an answer kept from an earlier look).
	 *
	 * @param string $since_utc From (UTC).
	 * @param string $until_utc Up to, not including (UTC; empty: up to now). 0.6.3.
	 * @return array[] { lat, lon, n, failed, label }
	 */
	public static function places( $since_utc, $until_utc = '' ) {
		global $wpdb;
		// (Up to $until_utc, not including it, when given: a period that ended, like last year.)
		$until = preg_match( '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', (string) $until_utc ) ? (string) $until_utc : '9999-12-31 23:59:59';
		// Addresses kept whole (not shortened to ".x"), with their sign-ins and failed sign-ins.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT ip, SUM(count) n, SUM(IF(message_key LIKE %s, count, 0)) f FROM %i WHERE last_at >= %s AND last_at < %s AND ip <> '' AND ip NOT LIKE %s AND ( message_key LIKE %s OR message_key = 'user_logged_in' ) GROUP BY ip ORDER BY n DESC, ip ASC LIMIT 300", '%login_failed', DoctorX_Hardening_Activity::table(), $since_utc, $until, '%x', '%login_failed' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$out   = array();
		if ( '' === (string) DoctorX_Hardening_Activity::settings()['geo'] ) {
			return $out; // No way to place an address is chosen: nothing to show, nothing to ask.
		}
		if ( function_exists( 'wp_prime_option_caches' ) && ! wp_using_ext_object_cache() ) {
			// One query for what is kept about all these addresses, instead of two for each.
			$names = array();
			foreach ( (array) $rows as $r ) {
				$k       = 'drxh_activity_geo_' . md5( $r->ip . '|' . DoctorX_Hardening_Activity::settings()['geo'] );
				$names[] = '_transient_' . $k;
				$names[] = '_transient_timeout_' . $k;
			}
			wp_prime_option_caches( $names );
		}
		foreach ( (array) $rows as $r ) {
			$g = self::lookup( $r->ip, false );
			if ( ! isset( $g['lat'], $g['lon'] ) || null === $g['lat'] ) {
				continue;
			}
			$k = round( (float) $g['lat'], 1 ) . ',' . round( (float) $g['lon'], 1 );
			if ( ! isset( $out[ $k ] ) ) {
				$out[ $k ] = array( 'lat' => (float) $g['lat'], 'lon' => (float) $g['lon'], 'n' => 0, 'failed' => 0, 'label' => trim( ( isset( $g['city'] ) ? $g['city'] : '' ) . ', ' . ( isset( $g['country'] ) ? $g['country'] : '' ), ', ' ) );
			}
			$out[ $k ]['n']      += (int) $r->n;
			$out[ $k ]['failed'] += (int) $r->f;
		}
		return array_values( $out );
	}

	/**
	 * A plain SVG map: an equirectangular grid with a dot per place (area by number), failed in red, good in blue.
	 *
	 * @param array[] $places places().
	 * @return string SVG (escaped).
	 */
	public static function svg( array $places ) {
		$w   = 720;
		$h   = 360;
		$max = 1;
		foreach ( $places as $p ) {
			$max = max( $max, $p['n'] );
		}
		$o  = '<svg id="drx-i-map-svg" viewBox="0 0 ' . $w . ' ' . $h . '" width="100%" style="max-width:720px;background:#eef3f8;border:1px solid #c3c4c7" role="img" aria-label="' . esc_attr__( 'Where sign-ins came from', 'doctorx-hardening' ) . '">';
		for ( $lon = -150; $lon <= 150; $lon += 30 ) {
			$x  = ( $lon + 180 ) * 2;
			$o .= '<line x1="' . $x . '" y1="0" x2="' . $x . '" y2="' . $h . '" stroke="#d0d7de" stroke-width="0.5"/>';
		}
		for ( $lat = -60; $lat <= 60; $lat += 30 ) {
			$y  = ( 90 - $lat ) * 2;
			$o .= '<line x1="0" y1="' . $y . '" x2="' . $w . '" y2="' . $y . '" stroke="' . ( 0 === $lat ? '#a7b4c2' : '#d0d7de' ) . '" stroke-width="0.5"/>';
		}
		foreach ( $places as $p ) {
			$x  = round( ( $p['lon'] + 180 ) * 2, 1 );
			$y  = round( ( 90 - $p['lat'] ) * 2, 1 );
			$r  = round( 2 + 10 * sqrt( $p['n'] / $max ), 1 );
			$c  = $p['failed'] * 2 >= $p['n'] ? '#b32d2e' : '#2271b1';
			/* translators: 1: place, 2: sign-ins, 3: failed */
			$t  = sprintf( __( '%1$s: %2$d sign-ins, %3$d failed', 'doctorx-hardening' ), $p['label'], $p['n'], $p['failed'] );
			$o .= '<circle cx="' . $x . '" cy="' . $y . '" r="' . $r . '" fill="' . $c . '" fill-opacity="0.6"><title>' . esc_html( $t ) . '</title></circle>';
		}
		return $o . '</svg>';
	}

	/** Stream a Google static map of the places (only with the owner's key; the key stays on the server). */
	public static function google_map() {
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_map' );
		$key = DoctorX_Hardening_Activity_Vault::get( 'geo:google_maps' );
		if ( '' === $key || empty( DoctorX_Hardening_Activity::settings()['geo_map'] ) || ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			wp_die( '', '', array( 'response' => 404 ) ); // No key, no map, or a website set up not to send (review 2).
		}
		// The nonce and both capabilities were checked above.
		$days    = isset( $_GET['days'] ) ? max( 1, min( 3650, absint( $_GET['days'] ) ) ) : 30;
		// The period's own first and last moments when the screen gives them (0.6.3; "days" stays for older links).
		$from    = isset( $_GET['from'] ) ? absint( $_GET['from'] ) : 0;
		$to      = isset( $_GET['to'] ) ? absint( $_GET['to'] ) : 0;
		$since   = isset( $_GET['from'] ) ? gmdate( 'Y-m-d H:i:s', $from ) : gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$markers = array();
		foreach ( array_slice( self::places( $since, $to > 0 ? gmdate( 'Y-m-d H:i:s', $to ) : '' ), 0, 60 ) as $p ) {
			$markers[] = 'markers=' . rawurlencode( 'size:tiny|color:' . ( $p['failed'] * 2 >= $p['n'] ? 'red' : 'blue' ) . '|' . round( $p['lat'], 3 ) . ',' . round( $p['lon'], 3 ) );
		}
		$res = wp_remote_get( 'https://maps.googleapis.com/maps/api/staticmap?size=640x320&scale=2&' . implode( '&', $markers ) . '&key=' . rawurlencode( $key ), array( 'timeout' => 8, 'redirection' => 0, 'sslverify' => true, 'headers' => array( 'X-DRX-Activity' => '1' ) ) );
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			wp_die( '', '', array( 'response' => 502 ) );
		}
		nocache_headers();
		header( 'Content-Type: image/png' );
		echo wp_remote_retrieve_body( $res ); // phpcs:ignore WordPress.Security.EscapeOutput -- an image.
		exit;
	}
}
