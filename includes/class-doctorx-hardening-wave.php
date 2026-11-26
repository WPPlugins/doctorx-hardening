<?php
/**
 * Many addresses at once (0.16.0, off until switched on): counts, in five-minute windows, how many different
 * addresses that are not signed in ask this site for pages, how many requests they make, and how many of them are
 * turned away (a probe ban 403). When the different addresses or the turned-away answers
 * reach the number set (300 by default), that window is a wave: the screen shows it, and when "Mail me" is ticked
 * the site's administration address gets one short mail, at most one every four hours.
 *
 * The mail and the screen give counts and the page paths asked most (query strings and numbers left out), never an
 * address: each address is kept only as a short keyed hash for the five minutes it is counted in.
 *
 * The counts are kept in 16 small rows (one per group of addresses), not one growing row, and only the last three
 * hours of windows (36) are kept for the screen. A visitor seen before in the same window costs one read and no write.
 *
 * What a WordPress site cannot see: a server whose PHP workers are all busy, timeouts and 504s happen before
 * WordPress runs. The web server's own logs and the nginx lane ceilings of this plugin cover that part.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Wave {

	const SHARD   = 'doctorx_hardening_wave_';
	const SHARDS  = 16;
	const LAST    = 'doctorx_hardening_wave_last';
	const HISTORY = 'doctorx_hardening_wave_history';
	const MAILED  = 'doctorx_hardening_wave_mailed';
	const WINDOW  = 300;
	const KEEP    = 36;
	const KEYS    = 400;
	const PATHS   = 30;
	const EVERY   = 14400;

	/** True once this request was counted (a request is counted once, also when it is turned away after). */
	private static $counted = false;

	public static function init() {
		add_action( 'template_redirect', array( __CLASS__, 'count' ), 1 );
		add_action( 'login_init', array( __CLASS__, 'count' ), 1 );
		add_action( 'doctorx_hardening_wave_mail', array( __CLASS__, 'mail' ) );
	}

	/** The window a moment is in. */
	public static function window( $t = null ) {
		return (int) floor( ( null === $t ? time() : (int) $t ) / self::WINDOW );
	}

	/** Count this request (a page or the sign-in screen). */
	public static function count() {
		self::note( false );
	}

	/** This request is turned away (counted as a request of its address, and as turned away). */
	public static function away() {
		self::note( true );
	}

	/**
	 * Count one request of this visitor.
	 *
	 * @param bool $away Whether it is turned away.
	 */
	private static function note( $away ) {
		if ( self::$counted || wp_doing_cron() || is_user_logged_in() ) {
			return;
		}
		$ip = DoctorX_Hardening_Guard::ip(); // A command line run has no address and is not counted.
		if ( '' === $ip || DoctorX_Hardening_Guard::never_paused( $ip ) ) {
			return;
		}
		self::$counted = true;
		$w             = self::window();
		self::close( $w );
		$hash  = hash_hmac( 'sha256', DoctorX_Hardening_Guard::key( $ip ), wp_salt( 'nonce' ) );
		$shard = hexdec( $hash[0] ) % self::SHARDS;
		$k     = substr( $hash, 1, 10 );
		$row   = self::row( $shard );
		$fresh = (int) $row['w'] !== $w;
		if ( ! $fresh && isset( $row['k'][ $k ] ) && ! $away ) {
			return; // Seen in this window, and not turned away: nothing to write.
		}
		$held = self::lock( self::SHARD . $shard );
		$row  = self::row( $shard );
		if ( (int) $row['w'] !== $w ) {
			$row = array( 'w' => $w, 'k' => array(), 'ips' => 0, 'n' => 0, 'away' => 0, 'full' => 0, 'p' => array() );
		}
		$new = ! isset( $row['k'][ $k ] );
		if ( $new ) {
			++$row['ips'];
			if ( count( $row['k'] ) < self::KEYS ) {
				$row['k'][ $k ] = 1;
			} else {
				$row['full'] = 1; // From here on an address of this group may be counted twice: the screen says "at least".
			}
			++$row['n'];
			$path = self::shape();
			if ( '' !== $path && ( isset( $row['p'][ $path ] ) || count( $row['p'] ) < self::PATHS ) ) {
				$row['p'][ $path ] = (int) ( $row['p'][ $path ] ?? 0 ) + 1;
			}
		}
		if ( $away ) {
			++$row['away'];
			if ( ! $new ) {
				++$row['n'];
			}
		}
		update_option( self::SHARD . $shard, $row, false );
		if ( $held ) {
			self::unlock( self::SHARD . $shard );
		}
	}

	/** The path of this request as a shape: no query, numbers as "N", lower case, 100 characters at most. */
	public static function shape( $uri = null ) {
		if ( null === $uri ) {
			$uri = isset( $_SERVER['REQUEST_URI'] ) ? wp_sanitize_redirect( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // Address characters only, then cut to its path.
		}
		$path = strtolower( (string) wp_parse_url( (string) $uri, PHP_URL_PATH ) );
		$path = (string) preg_replace( '/[0-9]+/', 'N', $path );
		return mb_substr( '' === $path ? '/' : $path, 0, 100 );
	}

	/** One group's row, read from the database. */
	private static function row( $shard ) {
		self::fresh( self::SHARD . $shard );
		$row = get_option( self::SHARD . $shard, array() );
		$row = is_array( $row ) ? $row : array();
		return array_merge( array( 'w' => -1, 'k' => array(), 'ips' => 0, 'n' => 0, 'away' => 0, 'full' => 0, 'p' => array() ), $row );
	}

	/**
	 * Close the windows before $w that are not closed yet: add the 16 groups up, keep the result, and start the mail
	 * of a wave. Done once, by the first request of a new window.
	 *
	 * @param int $w The window in force.
	 */
	public static function close( $w ) {
		$all = wp_load_alloptions();
		if ( isset( $all[ self::LAST ] ) && (int) $all[ self::LAST ] >= $w - 1 ) {
			return;
		}
		$held = self::lock( self::LAST );
		self::fresh( self::LAST );
		wp_cache_delete( 'alloptions', 'options' );
		$last = (int) get_option( self::LAST, 0 );
		if ( $last >= $w - 1 ) {
			if ( $held ) {
				self::unlock( self::LAST );
			}
			return;
		}
		$sum = array();
		for ( $i = 0; $i < self::SHARDS; $i++ ) {
			$row = self::row( $i );
			$rw  = (int) $row['w'];
			if ( $rw < 0 || $rw >= $w || $rw <= $last ) {
				continue;
			}
			if ( ! isset( $sum[ $rw ] ) ) {
				$sum[ $rw ] = array( 'w' => $rw, 'ips' => 0, 'n' => 0, 'away' => 0, 'full' => 0, 'p' => array() );
			}
			foreach ( array( 'ips', 'n', 'away', 'full' ) as $f ) {
				$sum[ $rw ][ $f ] += (int) $row[ $f ];
			}
			foreach ( (array) $row['p'] as $p => $n ) {
				$sum[ $rw ]['p'][ $p ] = (int) ( $sum[ $rw ]['p'][ $p ] ?? 0 ) + (int) $n;
			}
		}
		$hist  = self::history();
		$level = self::level();
		foreach ( $sum as $rw => $one ) {
			arsort( $one['p'] );
			$one['p']    = array_slice( $one['p'], 0, 5, true );
			$one['full'] = $one['full'] ? 1 : 0;
			$one['wave'] = ( $one['ips'] >= $level || $one['away'] >= $level ) ? 1 : 0;
			$hist[ $rw ] = $one;
		}
		ksort( $hist );
		$hist = array_slice( $hist, -self::KEEP, null, true );
		update_option( self::HISTORY, $hist, false );
		update_option( self::LAST, $w - 1, true );
		if ( $held ) {
			self::unlock( self::LAST );
		}
		foreach ( $sum as $rw => $one ) {
			if ( ! empty( $hist[ $rw ]['wave'] ) ) {
				/**
				 * A five-minute window reached the wave number.
				 *
				 * @param array $one Counts of the window: w, ips, n, away, p (paths => count).
				 */
				do_action( 'doctorx_hardening_wave', $hist[ $rw ] );
				if ( DoctorX_Hardening_Guard::on( 'wave_mail' ) && ! wp_next_scheduled( 'doctorx_hardening_wave_mail', array( (int) $rw ) ) ) {
					wp_schedule_single_event( time(), 'doctorx_hardening_wave_mail', array( (int) $rw ) );
				}
			}
		}
	}

	/** The wave number of the settings. */
	public static function level() {
		$s = DoctorX_Hardening_Guard::settings();
		return max( 1, (int) $s['wave_ips'] );
	}

	/** @return array window => counts, oldest first, the last three hours at most. */
	public static function history() {
		$h = get_option( self::HISTORY, array() );
		return is_array( $h ) ? $h : array();
	}

	/**
	 * The mail of a wave (in the background). One every four hours at most: the next wave inside the four hours is
	 * shown on the screen only.
	 *
	 * @param int $rw The window.
	 * @return bool Whether a mail went out.
	 */
	public static function mail( $rw ) {
		if ( ! DoctorX_Hardening_Guard::on( 'wave_watch' ) || ! DoctorX_Hardening_Guard::on( 'wave_mail' ) ) {
			return false;
		}
		$hist = self::history();
		$one  = $hist[ (int) $rw ] ?? null;
		if ( ! $one || empty( $one['wave'] ) ) {
			return false;
		}
		$held = self::lock( self::MAILED );
		self::fresh( self::MAILED );
		$last = (int) get_option( self::MAILED, 0 );
		if ( $last > time() - self::EVERY ) {
			if ( $held ) {
				self::unlock( self::MAILED );
			}
			return false;
		}
		update_option( self::MAILED, time(), false );
		if ( $held ) {
			self::unlock( self::MAILED );
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Many addresses at once', 'doctorx-hardening' ), $site );
		$lines   = array(
			/* translators: %s: date and time */
			sprintf( __( 'In the five minutes from %s:', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $rw * self::WINDOW ) ),
			/* translators: %s: a number */
			sprintf( __( 'Different addresses: %s', 'doctorx-hardening' ), ( ! empty( $one['full'] ) ? __( 'at least', 'doctorx-hardening' ) . ' ' : '' ) . number_format_i18n( (int) $one['ips'] ) ),
			/* translators: %s: a number */
			sprintf( __( 'Requests counted: %s', 'doctorx-hardening' ), number_format_i18n( (int) $one['n'] ) ),
			/* translators: %s: a number */
			sprintf( __( 'Turned away (banned): %s', 'doctorx-hardening' ), number_format_i18n( (int) $one['away'] ) ),
			'',
			__( 'Pages asked most (numbers shown as N):', 'doctorx-hardening' ),
		);
		foreach ( (array) $one['p'] as $p => $n ) {
			$lines[] = '  ' . number_format_i18n( (int) $n ) . '  ' . $p;
		}
		$lines[] = '';
		$lines[] = ( (int) $one['away'] > 0 ) ? __( 'The probe ban is turning part of them away.', 'doctorx-hardening' ) : __( 'Nothing turned them away. The probe ban, the "not found" count and the nginx lane ceilings on the same screen can help.', 'doctorx-hardening' );
		$lines[] = __( 'No other mail of this kind is sent for four hours. The screen keeps the last three hours:', 'doctorx-hardening' );
		$lines[] = admin_url( 'options-general.php?page=doctorx-hardening&tab=guard' );
		return (bool) wp_mail( get_option( 'admin_email' ), $subject, implode( "\n", $lines ) );
	}

	/**
	 * Read an option afresh next time: out of the cache, and off the list of options WordPress noted as missing
	 * ("notoptions"). Another process may have written it since, and add_option() trusts that list.
	 *
	 * @param string $option Option name.
	 */
	private static function fresh( $option ) {
		wp_cache_delete( $option, 'options' );
		$no = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $no ) && isset( $no[ $option ] ) ) {
			unset( $no[ $option ] );
			wp_cache_set( 'notoptions', $no, 'options' );
		}
	}

	/**
	 * Let a lock go (and keep its name off the list of missing options, which would grow with a persistent cache).
	 *
	 * @param string $key The lock's name (without _lk).
	 */
	private static function unlock( $key ) {
		delete_option( $key . '_lk' );
		self::fresh( $key . '_lk' );
	}

	/**
	 * A short lock held in an option.
	 *
	 * @param string $key The lock's name (without _lk).
	 * @return bool Whether it is held.
	 */
	private static function lock( $key ) {
		for ( $try = 0; $try < 100; $try++ ) {
			self::fresh( $key . '_lk' );
			if ( add_option( $key . '_lk', (string) time(), '', false ) ) {
				return true;
			}
			if ( 0 === $try ) {
				$at = (int) get_option( $key . '_lk', 0 );
				if ( $at && $at < time() - 10 ) {
					self::unlock( $key );
					continue;
				}
			}
			usleep( 20000 );
		}
		return false;
	}

	/** Forget every count (switched off, or by uninstall). */
	public static function forget() {
		for ( $i = 0; $i < self::SHARDS; $i++ ) {
			delete_option( self::SHARD . $i );
			self::unlock( self::SHARD . $i );
		}
		foreach ( array( self::LAST, self::HISTORY, self::MAILED, self::LAST . '_lk', self::MAILED . '_lk' ) as $o ) {
			delete_option( $o );
		}
		wp_unschedule_hook( 'doctorx_hardening_wave_mail' ); // Every waiting mail, whatever window it names.
	}

	/**
	 * The windows of the last three hours for the screen, newest first, quiet windows included.
	 *
	 * @return array[] Each: w, ips, n, away, full, wave, p.
	 */
	public static function rows() {
		$hist = self::history();
		$now  = self::window() - 1;
		$out  = array();
		for ( $rw = $now; $rw > $now - self::KEEP; $rw-- ) {
			$out[] = $hist[ $rw ] ?? array( 'w' => $rw, 'ips' => 0, 'n' => 0, 'away' => 0, 'full' => 0, 'wave' => 0, 'p' => array() );
		}
		return $out;
	}
}
