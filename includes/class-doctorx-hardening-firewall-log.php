<?php
/**
 * The firewall's log (0.20.0): the newest requests it refused, and those it would have refused (learning mode, a
 * trusted address, a checked crawler). The engine writes one line a request to log.php in the firewall's data
 * folder; this class reads it for the settings screen and keeps it short: about 2,000 lines, none older than 14 days.
 *
 * A line holds the time, the address, the country (when Cloudflare named it), the method, the path with values that
 * look secret removed, the reason and a shortened browser name. Never a request body, a cookie or a password.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * The blocked-request log.
 */
final class DoctorX_Hardening_Firewall_Log {

	/** Every field of a line, for a line written by an older engine. */
	const BLANK = array(
		'cc' => '',
		'm'  => '',
		'p'  => '',
		'r'  => '',
		'w'  => '',
		'in' => '',
		'a'  => 'block',
		'n'  => '',
		'ua' => '',
		'id' => 0,
		'h'  => '',
	);

	/** @return string The log file ('' when there is none). */
	public static function file() {
		$dir = DoctorX_Hardening_Firewall::data_dir();
		return '' !== $dir && is_file( $dir . '/log.php' ) ? $dir . '/log.php' : '';
	}

	/**
	 * Every line of the log, oldest first.
	 *
	 * @return array
	 */
	public static function all() {
		$f = self::file();
		if ( '' === $f ) {
			return array();
		}
		$raw = (string) DoctorX_Hardening_Firewall::fs()->get_contents( $f );
		return self::lines( $raw );
	}

	/**
	 * The lines of the log's text.
	 *
	 * @param string $raw The file.
	 * @return array
	 */
	public static function lines( $raw ) {
		$raw = (string) $raw;
		if ( 0 === strpos( $raw, DoctorX_Hardening_Firewall_Engine::HEAD ) ) {
			$raw = substr( $raw, strlen( DoctorX_Hardening_Firewall_Engine::HEAD ) );
		}
		$out = array();
		foreach ( explode( "\n", $raw ) as $line ) {
			$row = '' === trim( $line ) ? null : json_decode( $line, true );
			if ( is_array( $row ) && isset( $row['t'], $row['ip'], $row['why'] ) ) {
				$out[] = self::clean_row( $row + self::BLANK );
			}
		}
		return $out;
	}

	/**
	 * One log line, sanitized as it is read: numbers as numbers, text with no tags and no control characters.
	 *
	 * @param array $row The line.
	 * @return array
	 */
	private static function clean_row( array $row ) {
		foreach ( $row as $k => $v ) {
			if ( 't' === $k || 'id' === $k ) {
				$row[ $k ] = (int) $v;
			} elseif ( in_array( $k, array( 'p', 'w', 'in', 'ua' ), true ) ) {
				$row[ $k ] = is_scalar( $v ) ? trim( (string) preg_replace( '/[\x00-\x1f\x7f]+/', ' ', wp_strip_all_tags( wp_check_invalid_utf8( (string) $v, true ) ) ) ) : '';
			} else {
				$row[ $k ] = is_scalar( $v ) ? sanitize_text_field( (string) $v ) : '';
			}
		}
		return $row;
	}

	/**
	 * The newest lines.
	 *
	 * @param int    $n   How many.
	 * @param string $why Only this reason ('' all; 'would' only those not refused).
	 * @return array Newest first.
	 */
	public static function newest( $n = 100, $why = '' ) {
		$out = array();
		foreach ( array_reverse( self::all() ) as $row ) {
			if ( '' === $why || ( 'would' === $why ? 'would' === $row['a'] : $why === $row['why'] ) ) {
				$out[] = $row;
				if ( count( $out ) >= $n ) {
					break;
				}
			}
		}
		return $out;
	}

	/**
	 * The reasons of the last while, most first.
	 *
	 * @param int $secs How far back.
	 * @return array reason => number.
	 */
	public static function top_reasons( $secs ) {
		$from = time() - (int) $secs;
		$out  = array();
		foreach ( self::all() as $row ) {
			if ( (int) $row['t'] >= $from && 'would' !== $row['a'] ) {
				$out[ $row['why'] ] = ( isset( $out[ $row['why'] ] ) ? $out[ $row['why'] ] : 0 ) + 1;
			}
		}
		arsort( $out );
		return array_slice( $out, 0, 5, true );
	}

	/** @return array The reasons, with plain words. */
	public static function reasons() {
		return array(
			'rule'         => __( 'Firewall rule', 'doctorx-hardening' ),
			'banned-url'   => __( 'Banned address asked for', 'doctorx-hardening' ),
			'bad-post'     => __( 'Form sent with no browser name and no page it came from', 'doctorx-hardening' ),
			'fake-crawler' => __( 'Fake crawler', 'doctorx-hardening' ),
			'ip'           => __( 'Address blocked', 'doctorx-hardening' ),
			'country'      => __( 'Country blocked', 'doctorx-hardening' ),
			'ua'           => __( 'Browser name blocked', 'doctorx-hardening' ),
			'ref'          => __( 'Referring page blocked', 'doctorx-hardening' ),
			'host'         => __( 'Host name blocked', 'doctorx-hardening' ),
			'auto'         => __( 'Blocked for a while', 'doctorx-hardening' ),
			'probe-ban'    => __( 'Probe ban', 'doctorx-hardening' ),
			'drop'         => __( 'DROP list', 'doctorx-hardening' ),
			'rate-all'     => __( 'Too many requests', 'doctorx-hardening' ),
			'rate-hum'     => __( 'Too many requests from a visitor', 'doctorx-hardening' ),
			'rate-cra'     => __( 'Too many requests from a crawler', 'doctorx-hardening' ),
			'rate-h4'      => __( 'Too many "not found" answers to a visitor', 'doctorx-hardening' ),
			'rate-c4'      => __( 'Too many "not found" answers to a crawler', 'doctorx-hardening' ),
			'rate-scan'    => __( 'Too many scanner-only addresses', 'doctorx-hardening' ),
		);
	}

	/**
	 * A reason in plain words.
	 *
	 * @param string $why Reason.
	 * @return string
	 */
	public static function reason_label( $why ) {
		$all = self::reasons();
		return isset( $all[ $why ] ) ? $all[ $why ] : (string) $why;
	}

	/**
	 * Keep the log short: about 2,000 lines and none older than 14 days. The engine adds lines while this runs, so
	 * the file is locked the same way it locks it.
	 *
	 * @return int Lines kept.
	 */
	public static function prune() {
		$f = self::file();
		if ( '' === $f ) {
			return 0;
		}
		try {
			$h = new SplFileObject( $f, 'r+' );
		} catch ( Throwable $e ) {
			return 0;
		}
		if ( ! $h->flock( LOCK_EX ) ) {
			return 0;
		}
		$raw = '';
		while ( ! $h->eof() ) {
			$raw .= (string) $h->fgets();
		}
		$rows = self::lines( $raw );
		$from = time() - DoctorX_Hardening_Firewall::LOG_DAYS * DAY_IN_SECONDS;
		$keep = array();
		$last = array_slice( $rows, -DoctorX_Hardening_Firewall::LOG_LINES );
		$gone = array_slice( $rows, 0, count( $rows ) - count( $last ) );
		foreach ( $last as $row ) {
			if ( (int) $row['t'] >= $from ) {
				$keep[] = (string) wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
			} else {
				$gone[] = $row;
			}
		}
		if ( count( $keep ) !== count( $rows ) ) {
			$h->ftruncate( 0 );
			$h->rewind();
			$h->fwrite( DoctorX_Hardening_Firewall_Engine::HEAD . ( $keep ? implode( "\n", $keep ) . "\n" : '' ) );
			$h->fflush();
		}
		$h->flock( LOCK_UN );
		$h = null;
		if ( $gone ) {
			/**
			 * Lines the log trims (too many, or older than 14 days), for the weekly count.
			 *
			 * @param array $gone The lines.
			 */
			do_action( 'doctorx_hardening_firewall_log_trimmed', $gone );
		}
		return count( $keep );
	}

	/** Empty the log. */
	public static function clear() {
		$f = self::file();
		if ( '' !== $f ) {
			DoctorX_Hardening_Firewall::fs()->put_contents( $f, DoctorX_Hardening_Firewall_Engine::HEAD, 0644 );
		}
	}
}
