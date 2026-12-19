<?php
/**
 * Wordfence's firewall settings, brought into the DoctorX firewall (0.20.0).
 *
 * Read on this website, from Wordfence's own tables ({prefix}wfconfig and {prefix}wfblocks7) and the firewall
 * status Wordfence keeps in wp-content/wflogs (or its wfwafconfig table). Nothing is sent anywhere, and Wordfence is
 * not changed. A dry run lists everything and changes nothing.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * Wordfence import, firewall part.
 */
final class DoctorX_Hardening_Firewall_Import {

	/** Wordfence's rate limits and ours. */
	const LIMITS = array(
		'maxGlobalRequests'   => 'all',
		'maxRequestsHumans'   => 'hum',
		'maxRequestsCrawlers' => 'cra',
		'max404Humans'        => 'h4',
		'max404Crawlers'      => 'c4',
		'maxScanHits'         => 'scan',
	);

	/** The settings read from wfconfig. */
	const KEYS = array(
		'firewallEnabled',
		'blockFakeBots',
		'neverBlockBG',
		'maxGlobalRequests',
		'maxGlobalRequests_action',
		'maxRequestsHumans',
		'maxRequestsHumans_action',
		'maxRequestsCrawlers',
		'maxRequestsCrawlers_action',
		'max404Humans',
		'max404Humans_action',
		'max404Crawlers',
		'max404Crawlers_action',
		'maxScanHits',
		'maxScanHits_action',
		'blockedTime',
		'bannedURLs',
		'allowed404s',
		'whitelisted',
		'other_blockBadPOST',
		'wafAlertThreshold',
		'wafAlertInterval',
		'wafAlertOnAttacks',
		'other_WFNet',
		'howGetIPs',
		'liveTrafficEnabled',
		'cbl_restOfSiteBlocked',
	);

	/** Wordfence's kinds of block that last: by hand, country, pattern, automatic made lasting. */
	const LASTING = array( 1, 3, 4, 9 );

	/**
	 * Read Wordfence's firewall settings and blocks and bring them over.
	 *
	 * @param bool $dry_run List only, change nothing.
	 * @return string[] Plain lines: what was (or would be) brought over, and what was left and why.
	 */
	public static function import_wordfence( $dry_run = true ) {
		wp_cache_delete( 'rows', DoctorX_Hardening_Wordfence_Import::GROUP ); // Read Wordfence's tables as they are now.
		$out  = array();
		$conf = self::config();
		if ( null === $conf ) {
			return array( __( 'Firewall: no Wordfence settings were found on this website (no wfconfig table).', 'doctorx-hardening' ) );
		}
		$verb   = $dry_run ? __( 'Would set', 'doctorx-hardening' ) : __( 'Set', 'doctorx-hardening' );
		$now    = DoctorX_Hardening_Firewall::settings();
		$change = array();

		// The firewall and its mode.
		$waf  = self::waf_status();
		$mode = 'enabled' === $waf ? 'protect' : ( 'learning-mode' === $waf || self::yes( $conf, 'firewallEnabled' ) ? 'learning' : 'off' );
		$rank = array_flip( array( 'off', 'learning', 'protect' ) );
		if ( 'off' === $mode ) {
			$out[] = __( 'Firewall: Wordfence\'s firewall is off here, so the DoctorX firewall stays as it is.', 'doctorx-hardening' );
		} elseif ( $rank[ $now['mode'] ] >= $rank[ $mode ] ) {
			$out[] = __( 'Firewall: the DoctorX firewall already runs in this mode or a stronger one; its mode stays as it is.', 'doctorx-hardening' );
		} else {
			$change['mode'] = $mode;
			$words          = array(
				'enabled'       => __( 'Wordfence\'s firewall was protecting', 'doctorx-hardening' ),
				'learning-mode' => __( 'Wordfence\'s firewall was learning', 'doctorx-hardening' ),
				'disabled'      => __( 'Wordfence\'s firewall rules were off, its blocking and rate limits on', 'doctorx-hardening' ),
				''              => __( 'Wordfence\'s blocking and rate limits were on; its firewall status could not be read', 'doctorx-hardening' ),
			);
			/* translators: 1: Would set or Set, 2: what Wordfence did, 3: Protect or Learning */
			$out[] = sprintf( __( 'Firewall: %1$s the mode to %3$s (%2$s).', 'doctorx-hardening' ), $verb, isset( $words[ $waf ] ) ? $words[ $waf ] : $words[''], 'protect' === $mode ? __( 'Protect', 'doctorx-hardening' ) : __( 'Learning', 'doctorx-hardening' ) );
			if ( '' !== self::wordfence_prepend() ) {
				$out[] = __( 'Firewall: Wordfence ran before WordPress (auto_prepend_file). Press "Run before WordPress" on the Firewall tab: Wordfence\'s early file is run after ours while it is still there, and its line comes back if you stop ours.', 'doctorx-hardening' );
			}
		}

		// Rate limits.
		$limits = $now['limits'];
		$on     = self::yes( $conf, 'firewallEnabled' );
		foreach ( self::LIMITS as $wf => $ours ) {
			$n   = isset( $conf[ $wf ] ) && ctype_digit( trim( (string) $conf[ $wf ] ) ) ? (int) $conf[ $wf ] : 0;
			$act = isset( $conf[ $wf . '_action' ] ) && 'block' === $conf[ $wf . '_action' ] ? 'block' : 'throttle';
			if ( ! $on || $n < 1 ) {
				continue;
			}
			$limits[ $ours ] = array( $n, $act );
			/* translators: 1: Would set or Set, 2: the Wordfence setting, 3: a number, 4: throttle or block */
			$out[] = sprintf( __( 'Rate limit: %1$s %2$s to %3$d a minute, then %4$s.', 'doctorx-hardening' ), $verb, $wf, $n, 'block' === $act ? __( 'block', 'doctorx-hardening' ) : __( 'slow down', 'doctorx-hardening' ) );
		}
		if ( $limits !== $now['limits'] ) {
			$change['limits'] = $limits;
		}
		if ( ! $on ) {
			$out[] = __( 'Rate limits: Wordfence\'s rate limiting was off, so none were brought over.', 'doctorx-hardening' );
		}
		if ( isset( $conf['blockedTime'] ) && (int) $conf['blockedTime'] > 0 ) {
			$change['block_secs'] = (int) $conf['blockedTime'];
			/* translators: 1: Would set or Set, 2: a number of hours */
			$out[] = sprintf( __( 'Block time: %1$s to %2$s hours.', 'doctorx-hardening' ), $verb, number_format_i18n( (int) $conf['blockedTime'] / HOUR_IN_SECONDS, 2 ) );
		}
		if ( isset( $conf['neverBlockBG'] ) && 'treatAsOtherCrawlers' === $conf['neverBlockBG'] ) {
			$out[] = __( 'Crawlers: Wordfence counted Google like any crawler. The DoctorX firewall never limits search crawlers whose address it checked.', 'doctorx-hardening' );
		}

		// Switches.
		foreach ( array(
			'blockFakeBots'      => array( 'block_fake', __( 'Block fake Google and Bing crawlers', 'doctorx-hardening' ) ),
			'other_blockBadPOST' => array( 'bad_post', __( 'Block bad forms', 'doctorx-hardening' ) ),
		) as $wf => $ours ) {
			if ( ! isset( $conf[ $wf ] ) ) {
				continue;
			}
			$change[ $ours[0] ] = self::yes( $conf, $wf ) ? 1 : 0;
			/* translators: 1: Would set or Set, 2: a setting, 3: on or off */
			$out[] = sprintf( __( 'Switch: %1$s "%2$s" %3$s.', 'doctorx-hardening' ), $verb, $ours[1], self::yes( $conf, $wf ) ? __( 'on', 'doctorx-hardening' ) : __( 'off', 'doctorx-hardening' ) );
		}

		// Lists.
		foreach ( array(
			'bannedURLs'  => array( 'banned_urls', __( 'Banned addresses', 'doctorx-hardening' ) ),
			'allowed404s' => array( 'allowed404', __( '"Not found" that never counts', 'doctorx-hardening' ) ),
		) as $wf => $ours ) {
			$add = self::lines( isset( $conf[ $wf ] ) ? $conf[ $wf ] : '' );
			$had = self::lines( $now[ $ours[0] ] );
			$new = array_values( array_diff( $add, $had ) );
			if ( ! $new ) {
				continue;
			}
			$change[ $ours[0] ] = implode( "\n", array_merge( $had, $new ) );
			/* translators: 1: Would set or Set, 2: a list, 3: the lines added */
			$out[] = sprintf( __( 'List: %1$s "%2$s" with %3$s added.', 'doctorx-hardening' ), $verb, $ours[1], implode( ', ', $new ) );
		}

		// Alert.
		if ( isset( $conf['wafAlertThreshold'] ) && (int) $conf['wafAlertThreshold'] > 0 ) {
			$change['burst_n']    = (int) $conf['wafAlertThreshold'];
			$change['burst_secs'] = isset( $conf['wafAlertInterval'] ) && (int) $conf['wafAlertInterval'] > 0 ? (int) $conf['wafAlertInterval'] : 600;
			/* translators: 1: Would set or Set, 2: a number, 3: a number of seconds */
			$out[] = sprintf( __( 'Alert: %1$s to %2$d refused attacks in %3$d seconds.', 'doctorx-hardening' ), $verb, $change['burst_n'], $change['burst_secs'] );
		}

		// What is only reported.
		if ( isset( $conf['howGetIPs'] ) && '' !== (string) $conf['howGetIPs'] ) {
			/* translators: %s: Wordfence's setting */
			$out[] = sprintf( __( 'Address reading: Wordfence read the visitor\'s address with "%s". The DoctorX firewall reads it as set in Sign-in and server; nothing was changed there.', 'doctorx-hardening' ), sanitize_text_field( (string) $conf['howGetIPs'] ) );
		}
		if ( self::yes( $conf, 'liveTrafficEnabled' ) ) {
			$out[] = __( 'Live traffic: Wordfence kept every visit. The DoctorX firewall keeps only refused requests (the log on the Firewall tab).', 'doctorx-hardening' );
		}

		// Trusted addresses.
		$trust = self::trusted_items( isset( $conf['whitelisted'] ) ? (string) $conf['whitelisted'] : '' );
		if ( $trust['add'] ) {
			/* translators: 1: Would add or Added, 2: addresses */
			$out[] = sprintf( __( 'Trusted list (Sign-in and server): %1$s %2$s.', 'doctorx-hardening' ), $dry_run ? __( 'Would add', 'doctorx-hardening' ) : __( 'Added', 'doctorx-hardening' ), implode( ', ', $trust['add'] ) );
		}
		foreach ( $trust['skip'] as $item ) {
			/* translators: %s: an entry of Wordfence's allowlist */
			$out[] = sprintf( __( 'Trusted list: left out "%s" (a pattern that is not one range); add it by hand if it is needed.', 'doctorx-hardening' ), $item );
		}

		// Blocks.
		$blocks = self::blocks();
		foreach ( $blocks['lines'] as $line ) {
			$out[] = $line;
		}

		if ( $dry_run ) {
			$out[] = __( 'Dry run: nothing was changed.', 'doctorx-hardening' );
			return $out;
		}

		if ( $change ) {
			DoctorX_Hardening_Firewall::save( $change );
		}
		if ( $trust['add'] ) {
			self::trust_all( $trust['add'] );
		}
		$made = 0;
		foreach ( $blocks['add'] as $b ) {
			$r = DoctorX_Hardening_Firewall::block( $b[0], $b[1], $b[2], $b[3] );
			if ( is_wp_error( $r ) ) {
				/* translators: 1: a block, 2: why it was not made */
				$out[] = sprintf( __( 'Block: "%1$s" was not made: %2$s', 'doctorx-hardening' ), $b[1], $r->get_error_message() );
			} else {
				++$made;
			}
		}
		if ( $made ) {
			/* translators: %d: number of blocks */
			$out[] = sprintf( _n( 'Blocks: %d block made.', 'Blocks: %d blocks made.', $made, 'doctorx-hardening' ), $made );
		}
		if ( DoctorX_Hardening_Firewall::on() ) {
			DoctorX_Hardening_Firewall::install();
			DoctorX_Hardening_Firewall::ensure();
		} else {
			DoctorX_Hardening_Firewall::write_config();
		}
		$out[] = __( 'Firewall import done. Wordfence was not changed: switch its firewall off once the DoctorX firewall works as you want.', 'doctorx-hardening' );
		return $out;
	}

	/**
	 * Rows of one of Wordfence's tables (its name in lower case, or as older versions wrote it).
	 *
	 * @param string $table Table, without the prefix: wfconfig, wfblocks7 or wfwafconfig.
	 * @return array|null Rows, or null when the table is not there.
	 */
	public static function rows( $table ) {
		$names = array(
			'wfconfig'    => array( 'wfconfig', 'wfConfig' ),
			'wfblocks7'   => array( 'wfblocks7', 'wfBlocks7' ),
			'wfwafconfig' => array( 'wfwafconfig', 'wfWafConfig' ),
		);
		if ( ! isset( $names[ $table ] ) ) {
			return null;
		}
		// Only the rows and columns this part reads: some of Wordfence's settings rows are large. Read through the import's one reader.
		$cols = 'wfblocks7' === $table ? array( 'type', 'IP', 'reason', 'expiration', 'parameters' ) : array( 'name', 'val' );
		$col  = 'wfblocks7' === $table ? 'type' : 'name';
		$want = 'wfblocks7' === $table ? array_map( 'strval', self::LASTING ) : ( 'wfconfig' === $table ? self::KEYS : array( 'wafStatus' ) );
		foreach ( $names[ $table ] as $name ) {
			$rows = DoctorX_Hardening_Wordfence_Import::table_rows( $name, $cols, $col, $want );
			if ( null !== $rows ) {
				return $rows;
			}
		}
		return null;
	}

	/** @return array|null name => value of the wfconfig settings this part reads; null with no table. */
	private static function config() {
		$rows = self::rows( 'wfconfig' );
		if ( null === $rows ) {
			return null;
		}
		$out = array();
		foreach ( $rows as $r ) {
			if ( in_array( $r['name'], self::KEYS, true ) ) {
				$out[ $r['name'] ] = (string) $r['val'];
			}
		}
		return $out;
	}

	/**
	 * Is a Wordfence switch on?
	 *
	 * @param array  $conf Settings.
	 * @param string $key  Setting.
	 * @return bool
	 */
	private static function yes( array $conf, $key ) {
		return isset( $conf[ $key ] ) && in_array( strtolower( trim( (string) $conf[ $key ] ) ), array( '1', 'true', 'on', 'yes' ), true );
	}

	/**
	 * Wordfence's firewall status: enabled, learning-mode, disabled, or '' when it cannot be read.
	 *
	 * @return string
	 */
	public static function waf_status() {
		$rows = self::rows( 'wfwafconfig' );
		foreach ( is_array( $rows ) ? $rows : array() as $r ) {
			if ( 'wafStatus' === $r['name'] && in_array( (string) $r['val'], array( 'enabled', 'learning-mode', 'disabled' ), true ) ) {
				return (string) $r['val'];
			}
		}
		$dir = WP_CONTENT_DIR . '/wflogs';
		foreach ( array( 'config-livewaf.php', 'config.php', 'config-synced.php' ) as $f ) {
			if ( ! is_file( $dir . '/' . $f ) ) {
				continue;
			}
			$text = (string) DoctorX_Hardening_Firewall::fs()->get_contents( $dir . '/' . $f );
			if ( preg_match( '/s:9:"wafStatus";s:\d+:"(enabled|learning-mode|disabled)"/', $text, $m ) ) {
				return $m[1];
			}
		}
		return '';
	}

	/** @return string Wordfence's early file, when PHP runs one first ('' none). */
	private static function wordfence_prepend() {
		$p = (string) ini_get( 'auto_prepend_file' );
		return false !== stripos( $p, 'wordfence-waf.php' ) ? $p : '';
	}

	/**
	 * The lines of a Wordfence list (written one a line, or with commas in older versions).
	 *
	 * @param string $text Text.
	 * @return string[]
	 */
	private static function lines( $text ) {
		$text = (string) $text;
		$sep  = false === strpos( $text, "\n" ) && false !== strpos( $text, ',' ) ? '/,/' : '/[\r\n]+/';
		$out  = array();
		foreach ( preg_split( $sep, $text, -1, PREG_SPLIT_NO_EMPTY ) as $line ) {
			$line = trim( (string) preg_replace( '/[\x00-\x1f\x7f]+/', '', $line ) );
			if ( '' !== $line && ! in_array( $line, $out, true ) ) {
				$out[] = $line;
			}
		}
		return $out;
	}

	/**
	 * Wordfence's allowlist as entries of the trusted list (addresses and CIDR ranges).
	 *
	 * @param string $text Wordfence's list: commas or lines; 1.2.3.4, 1.2.3.0/24, 1.2.3.[4-9], 1.2.3.4-1.2.3.9.
	 * @return array add (entries not on the trusted list yet), skip (entries that could not be read).
	 */
	public static function trusted_items( $text ) {
		$out = array(
			'add'  => array(),
			'skip' => array(),
		);
		$sw = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		DoctorX_Hardening_Guard::forget();
		$has = (string) DoctorX_Hardening_Guard::settings()['trusted'];
		if ( $sw ) {
			restore_current_blog();
		}
		DoctorX_Hardening_Guard::forget();
		foreach ( preg_split( '/[\s,]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			$cidrs = self::cidrs( $item );
			if ( null === $cidrs ) {
				$out['skip'][] = sanitize_text_field( $item );
				continue;
			}
			foreach ( $cidrs as $c ) {
				$first = explode( '/', $c )[0];
				$whole = false === strpos( $c, '/' ) || ( 4 === strlen( (string) inet_pton( $first ) ) ? '/32' : '/128' ) === substr( $c, strrpos( $c, '/' ) );
				if ( ( $whole && DoctorX_Hardening_Guard::in_list( $first, $has ) ) || in_array( $c, $out['add'], true ) || false !== strpos( "\n" . $has . "\n", "\n" . $c . "\n" ) ) {
					continue;
				}
				$out['add'][] = $c;
			}
		}
		return $out;
	}

	/**
	 * One entry of Wordfence's allowlist as addresses and CIDR ranges.
	 *
	 * @param string $item Entry.
	 * @return string[]|null Null when it cannot be read as one range.
	 */
	public static function cidrs( $item ) {
		$item = trim( (string) $item );
		if ( preg_match( '/^[0-9a-f:.]+(?:\/\d{1,3})?$/i', $item ) ) {
			$r = DoctorX_Hardening_Firewall::range( $item );
			return null === $r ? null : array( strtolower( $item ) );
		}
		// 1.2.3.[4-9], and 10.[0-1].[0-255].[0-255] when every later part is whole.
		if ( preg_match( '/^(\d{1,3}|\[\d{1,3}-\d{1,3}\])(?:\.(\d{1,3}|\[\d{1,3}-\d{1,3}\])){3}$/', $item ) ) {
			$lo    = array();
			$hi    = array();
			$range = false;
			foreach ( explode( '.', $item ) as $part ) {
				if ( preg_match( '/^\[(\d+)-(\d+)\]$/', $part, $m ) ) {
					if ( $range && ( '0' !== $m[1] || '255' !== $m[2] ) ) {
						return null;
					}
					$range = true;
					$lo[]  = (int) $m[1];
					$hi[]  = (int) $m[2];
				} else {
					if ( $range ) {
						return null;
					}
					$lo[] = (int) $part;
					$hi[] = (int) $part;
				}
			}
			$item = implode( '.', $lo ) . '-' . implode( '.', $hi );
		}
		$r = DoctorX_Hardening_Firewall::range( $item );
		if ( null === $r || 8 !== strlen( $r[0] ) ) {
			return null; // Ranges written a-b are read for IPv4 only.
		}
		return self::v4_cidrs( hexdec( $r[0] ), hexdec( $r[1] ) );
	}

	/**
	 * The fewest CIDR ranges that cover lo to hi.
	 *
	 * @param int $lo First address.
	 * @param int $hi Last address.
	 * @return string[]|null Null when it takes more than 32.
	 */
	public static function v4_cidrs( $lo, $hi ) {
		$out = array();
		while ( $lo <= $hi ) {
			$bits = 32;
			while ( $bits > 0 ) {
				$size = 2 ** ( 33 - $bits );
				if ( 0 !== $lo % $size || $lo + $size - 1 > $hi ) {
					break;
				}
				--$bits;
			}
			$out[] = long2ip( $lo ) . ( 32 === $bits ? '' : '/' . $bits );
			$lo   += 2 ** ( 32 - $bits );
			if ( count( $out ) > 32 ) {
				return null;
			}
		}
		return $out;
	}

	/**
	 * Add entries to the trusted list.
	 *
	 * @param string[] $items Entries.
	 */
	private static function trust_all( array $items ) {
		$sw = is_multisite() && ! is_main_site();
		if ( $sw ) {
			switch_to_blog( get_main_site_id() );
		}
		DoctorX_Hardening_Guard::forget();
		$text = trim( (string) DoctorX_Hardening_Guard::settings()['trusted'] );
		DoctorX_Hardening_Guard::save( array( 'trusted' => trim( $text . "\n" . implode( "\n", $items ) ) ) );
		DoctorX_Hardening_Guard::forget();
		if ( $sw ) {
			restore_current_blog();
		}
		DoctorX_Hardening_Firewall::dirty();
	}

	/**
	 * Wordfence's lasting blocks that are still in force.
	 *
	 * @return array add (kind, value, seconds left or 0, reason), lines (what was found).
	 */
	public static function blocks() {
		$out  = array(
			'add'   => array(),
			'lines' => array(),
		);
		$rows = self::rows( 'wfblocks7' );
		if ( null === $rows ) {
			return $out;
		}
		$left = 0;
		$now  = time();
		foreach ( $rows as $r ) {
			$type = (int) $r['type'];
			$exp  = (int) $r['expiration'];
			if ( ! in_array( $type, self::LASTING, true ) ) {
				continue;
			}
			if ( $exp > 0 && $exp <= $now ) {
				++$left;
				continue;
			}
			$secs = $exp > 0 ? $exp - $now : 0;
			/* translators: %s: Wordfence's reason */
			$why = sprintf( __( 'From Wordfence: %s', 'doctorx-hardening' ), mb_substr( sanitize_text_field( (string) $r['reason'] ), 0, 160 ) );
			if ( 1 === $type || 9 === $type ) {
				$ip = self::ip_of( (string) $r['IP'] );
				if ( '' !== $ip ) {
					$out['add'][] = array( 'ip', $ip, $secs, $why );
				}
				continue;
			}
			$p = json_decode( (string) $r['parameters'], true );
			$p = is_array( $p ) ? $p : array();
			if ( 3 === $type ) {
				if ( isset( $p['blockSite'] ) && ! $p['blockSite'] ) {
					$out['lines'][] = __( 'Country block: Wordfence blocked these countries at sign-in only; the firewall blocks whole countries, so it was left out.', 'doctorx-hardening' );
					continue;
				}
				foreach ( isset( $p['countries'] ) && is_array( $p['countries'] ) ? $p['countries'] : array() as $cc ) {
					if ( preg_match( '/^[A-Za-z]{2}$/', (string) $cc ) ) {
						$out['add'][] = array( 'country', strtoupper( (string) $cc ), $secs, $why );
					}
				}
				continue;
			}
			// A pattern: Wordfence wants every part to match; one part is carried over as it is.
			$parts = array();
			foreach ( array(
				'ipRange'   => 'ip',
				'hostname'  => 'host',
				'userAgent' => 'ua',
				'referrer'  => 'ref',
			) as $wf => $kind ) {
				if ( isset( $p[ $wf ] ) && '' !== trim( (string) $p[ $wf ] ) ) {
					$parts[ $kind ] = 'ip' === $kind ? (string) preg_replace( '/\s+/', '', (string) $p[ $wf ] ) : trim( (string) $p[ $wf ] );
				}
			}
			if ( 1 === count( $parts ) ) {
				$out['add'][] = array( key( $parts ), reset( $parts ), $secs, $why );
			} elseif ( $parts ) {
				/* translators: %s: the parts of a Wordfence pattern */
				$out['lines'][] = sprintf( __( 'Pattern block: left out one made of several parts (%s); add the part that matters on the Firewall tab.', 'doctorx-hardening' ), sanitize_text_field( implode( ' + ', $parts ) ) );
			}
		}
		$kinds = array(
			'ip'      => __( 'address', 'doctorx-hardening' ),
			'country' => __( 'country', 'doctorx-hardening' ),
			'ua'      => __( 'browser name', 'doctorx-hardening' ),
			'ref'     => __( 'referring page', 'doctorx-hardening' ),
			'host'    => __( 'host name', 'doctorx-hardening' ),
		);
		foreach ( $out['add'] as $b ) {
			/* translators: 1: kind of block, 2: what is blocked, 3: until when */
			$out['lines'][] = sprintf( __( 'Block: %1$s %2$s, %3$s.', 'doctorx-hardening' ), $kinds[ $b[0] ], $b[1], $b[2] ? sprintf( /* translators: %s: a date */ __( 'until %s', 'doctorx-hardening' ), wp_date( 'Y-m-d H:i', $now + $b[2] ) ) : __( 'forever', 'doctorx-hardening' ) );
		}
		if ( $left ) {
			/* translators: %d: number of blocks */
			$out['lines'][] = sprintf( _n( 'Blocks: %d block had ended and was left out.', 'Blocks: %d blocks had ended and were left out.', $left, 'doctorx-hardening' ), $left );
		}
		return $out;
	}

	/**
	 * An address as Wordfence keeps it (16 bytes, IPv4 written the IPv6 way).
	 *
	 * @param string $bin Bytes.
	 * @return string
	 */
	public static function ip_of( $bin ) {
		if ( 16 !== strlen( $bin ) ) {
			return 4 === strlen( $bin ) ? (string) inet_ntop( $bin ) : '';
		}
		if ( str_repeat( "\0", 10 ) . "\xff\xff" === substr( $bin, 0, 12 ) ) {
			return (string) inet_ntop( substr( $bin, 12 ) );
		}
		return (string) inet_ntop( $bin );
	}
}
