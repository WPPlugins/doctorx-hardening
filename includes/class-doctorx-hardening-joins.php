<?php
/**
 * Where the 0.20.0 parts answer each other.
 *
 * The scan asks how the firewall stands (filter doctorx_hardening_firewall_status), and the weekly security summary
 * counts the requests the firewall refused and the scan issues still open (filter doctorx_hardening_weekly_counts).
 * The firewall log keeps about 2,000 lines, so the lines its five-minute work trims are counted here first, by
 * the hour, for 15 days.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * The joins between the firewall, the scan and the security mails.
 */
class DoctorX_Hardening_Joins {

	/** Refused requests trimmed from the firewall log: hour (Unix time) => { n: number, why: { reason => number } }. */
	const TRIMMED = 'doctorx_hardening_fw_trimmed';

	/** Hooks. */
	public static function init() {
		add_filter( 'doctorx_hardening_firewall_status', array( __CLASS__, 'firewall_status' ) );
		add_filter( 'doctorx_hardening_weekly_counts', array( __CLASS__, 'weekly_counts' ), 10, 2 );
		add_action( 'doctorx_hardening_firewall_log_trimmed', array( __CLASS__, 'trimmed' ) );
	}

	/**
	 * Filter doctorx_hardening_firewall_status: the firewall's mode, where it runs, and what is missing.
	 *
	 * @param mixed $status What another plugin answered (kept), or null.
	 * @return mixed
	 */
	public static function firewall_status( $status ) {
		if ( null !== $status || ! class_exists( 'DoctorX_Hardening_Firewall', false ) ) {
			return $status;
		}
		$mode = (string) DoctorX_Hardening_Firewall::settings()['mode'];
		if ( 'off' === $mode ) {
			return array(
				'state' => 'off',
				'text'  => '',
			);
		}
		$missing = DoctorX_Hardening_Firewall::missing();
		if ( $missing ) {
			return array(
				'state' => 'off',
				'text'  => __( 'Its switch is on, but it cannot run:', 'doctorx-hardening' ) . ' ' . implode( ' ', $missing ),
			);
		}
		$st    = DoctorX_Hardening_Firewall::state();
		$early = ! empty( DoctorX_Hardening_Firewall::settings()['early'] ) && ! empty( $st['early']['kind'] ) && empty( $st['parked'] );
		return array(
			'state' => 'protect' === $mode ? 'on' : 'learning',
			'text'  => $early ? __( 'It runs before WordPress.', 'doctorx-hardening' ) : __( 'It runs inside WordPress, before other plugins.', 'doctorx-hardening' ),
		);
	}

	/**
	 * Action doctorx_hardening_firewall_log_trimmed: count the refused requests the log is about to forget.
	 *
	 * @param array $rows The lines trimmed.
	 */
	public static function trimmed( $rows ) {
		$keep = self::tally();
		$was  = $keep;
		foreach ( (array) $rows as $row ) {
			if ( ! is_array( $row ) || ! isset( $row['t'], $row['why'] ) || ( isset( $row['a'] ) && 'would' === $row['a'] ) ) {
				continue;
			}
			$h   = (int) floor( (int) $row['t'] / HOUR_IN_SECONDS ) * HOUR_IN_SECONDS;
			$why = sanitize_key( (string) $row['why'] );
			if ( ! isset( $keep[ $h ] ) ) {
				$keep[ $h ] = array(
					'n'   => 0,
					'why' => array(),
				);
			}
			++$keep[ $h ]['n'];
			$keep[ $h ]['why'][ $why ] = ( isset( $keep[ $h ]['why'][ $why ] ) ? $keep[ $h ]['why'][ $why ] : 0 ) + 1;
		}
		$from = time() - 15 * DAY_IN_SECONDS;
		foreach ( array_keys( $keep ) as $h ) {
			if ( $h < $from ) {
				unset( $keep[ $h ] );
			}
		}
		if ( $keep !== $was ) {
			update_option( self::TRIMMED, $keep, false );
		}
	}

	/** @return array The trimmed counts, as kept. */
	private static function tally() {
		$v = get_option( self::TRIMMED, array() );
		return is_array( $v ) ? $v : array();
	}

	/**
	 * Filter doctorx_hardening_weekly_counts: requests the firewall refused since the summary's start, their
	 * reasons in plain words, and the scan issues open now.
	 *
	 * @param array $c     The counts.
	 * @param int   $since Unix time the counts started.
	 * @return array
	 */
	public static function weekly_counts( $c, $since = 0 ) {
		$c     = is_array( $c ) ? $c : array();
		$since = (int) $since;
		if ( class_exists( 'DoctorX_Hardening_Firewall', false ) && class_exists( 'DoctorX_Hardening_Firewall_Log', false ) && DoctorX_Hardening_Firewall::on() ) {
			$n   = 0;
			$why = array();
			foreach ( DoctorX_Hardening_Firewall_Log::all() as $row ) {
				if ( (int) $row['t'] >= $since && 'would' !== $row['a'] ) {
					++$n;
					$why[ $row['why'] ] = ( isset( $why[ $row['why'] ] ) ? $why[ $row['why'] ] : 0 ) + 1;
				}
			}
			foreach ( self::tally() as $h => $d ) {
				if ( (int) $h + HOUR_IN_SECONDS > $since && is_array( $d ) && isset( $d['n'] ) ) {
					$n += (int) $d['n'];
					foreach ( isset( $d['why'] ) ? (array) $d['why'] : array() as $k => $v ) {
						$why[ $k ] = ( isset( $why[ $k ] ) ? $why[ $k ] : 0 ) + (int) $v;
					}
				}
			}
			$words = array();
			foreach ( $why as $k => $v ) {
				$label           = DoctorX_Hardening_Firewall_Log::reason_label( $k );
				$words[ $label ] = ( isset( $words[ $label ] ) ? $words[ $label ] : 0 ) + $v;
			}
			$c['blocked'] = $n;
			$c['reasons'] = $words;
		}
		if ( class_exists( 'DoctorX_Hardening_Scan', false ) && is_array( DoctorX_Hardening_Scan::issues() ) && isset( DoctorX_Hardening_Scan::issues()['list'] ) ) {
			$c['scan_issues'] = count( DoctorX_Hardening_Scan::split()['open'] );
		}
		return $c;
	}
}
