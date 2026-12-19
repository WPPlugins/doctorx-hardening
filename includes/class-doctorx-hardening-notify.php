<?php
/**
 * Security mails: short plain emails to one or more addresses when something worth knowing happens. Each kind has
 * its own tick on Settings > Hardening > Sign-in extras and alerts, and all are off until ticked:
 *
 * - an administrator signed in (or only from a device and address not seen before);
 * - somebody signed in with a password from the breach lists;
 * - an address was paused (the password-guess lockout, the probe ban);
 * - the lost-password form was used for an administrator;
 * - the scan found issues of a chosen level or higher;
 * - the firewall was switched off;
 * - DoctorX Hardening was deactivated;
 * - other security events (from the firewall and the scan) of a chosen level or higher;
 * - a weekly summary with counts.
 *
 * Other parts of the plugin report with do_action( 'doctorx_hardening_security_event', $kind, $subject, $lines, $level ).
 * At most a set number of mails go out in an hour; the next mail says how many were held back.
 *
 * Nothing here runs on an ordinary page view: it listens to sign-ins, pauses and events, and the daily task.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Notify {

	const OPTION = 'doctorx_hardening_notify';
	const FLOOD  = 'doctorx_hardening_notify_flood';
	const COUNTS = 'doctorx_hardening_notify_counts';
	const WEEK   = 'doctorx_hardening_notify_week';
	const LEVELS = array( 'low', 'medium', 'high', 'critical' );

	/** @var array|null Settings, read once per request. */
	private static $settings = null;

	public static function defaults() {
		return array(
			'to'              => '',
			'admin_login'     => 0,
			'admin_login_new' => 0,
			'breach_login'    => 0,
			'lockout'         => 0,
			'lost_password'   => 0,
			'scan'            => 0,
			'scan_level'      => 'high',
			'firewall_off'    => 0,
			'deactivated'     => 0,
			'other'           => 0,
			'other_level'     => 'high',
			'weekly'          => 0,
			'per_hour'        => 10,
		);
	}

	/** @return array The ticks with their names, for the settings screen and the import. */
	public static function kinds() {
		return array(
			'admin_login'   => __( 'An administrator signed in', 'doctorx-hardening' ),
			'breach_login'  => __( 'Somebody signed in with a password from the breach lists', 'doctorx-hardening' ),
			'lockout'       => __( 'An address was paused (too many wrong passwords, a blocked user name, probing)', 'doctorx-hardening' ),
			'lost_password' => __( 'The lost-password form was used for an administrator', 'doctorx-hardening' ),
			'scan'          => __( 'The scan found issues', 'doctorx-hardening' ),
			'firewall_off'  => __( 'The firewall was switched off', 'doctorx-hardening' ),
			'deactivated'   => __( 'DoctorX Hardening was deactivated', 'doctorx-hardening' ),
			'other'         => __( 'Other security events (for example a burst of attacks stopped by the firewall)', 'doctorx-hardening' ),
			'weekly'        => __( 'A weekly summary', 'doctorx-hardening' ),
		);
	}

	/** @return array Settings (loaded with the site's other settings: asking costs no query). */
	public static function settings() {
		if ( null !== self::$settings ) {
			return self::$settings;
		}
		$all   = wp_load_alloptions();
		$saved = isset( $all[ self::OPTION ] ) ? get_option( self::OPTION, array() ) : array();
		$saved = is_array( $saved ) ? array_intersect_key( $saved, self::defaults() ) : array();
		self::$settings = self::within_limits( array_merge( self::defaults(), $saved ) );
		return self::$settings;
	}

	/**
	 * Every value in its type and inside its limits.
	 *
	 * @param array $s Settings with every key of defaults().
	 * @return array
	 */
	public static function within_limits( array $s ) {
		foreach ( array_keys( self::defaults() ) as $k ) {
			if ( ! in_array( $k, array( 'to', 'scan_level', 'other_level', 'per_hour' ), true ) ) {
				$s[ $k ] = empty( $s[ $k ] ) ? 0 : 1;
			}
		}
		$s['scan_level']  = in_array( $s['scan_level'], self::LEVELS, true ) ? $s['scan_level'] : 'high';
		$s['other_level'] = in_array( $s['other_level'], self::LEVELS, true ) ? $s['other_level'] : 'high';
		$s['per_hour']    = min( 100, max( 1, (int) $s['per_hour'] ) );
		$s['to']          = implode( ', ', self::address_list( (string) $s['to'] ) );
		return $s;
	}

	/**
	 * Addresses as typed (comma, space or one per line): the good ones, at most ten.
	 *
	 * @param string $raw Text.
	 * @return string[]
	 */
	public static function address_list( $raw ) {
		$out = array();
		foreach ( preg_split( '/[\s,;]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY ) as $one ) {
			$one = sanitize_email( $one );
			if ( '' !== $one && is_email( $one ) ) {
				$out[] = strtolower( $one );
			}
		}
		return array_slice( array_values( array_unique( $out ) ), 0, 10 );
	}

	/** @return string[] Where the mails go: the addresses set, or the site's admin address. */
	public static function recipients() {
		$to = self::address_list( self::settings()['to'] );
		if ( ! $to && is_email( (string) get_option( 'admin_email' ) ) ) {
			$to = array( (string) get_option( 'admin_email' ) );
		}
		return $to;
	}

	/**
	 * Store settings (merged with what is kept).
	 *
	 * @param array $s Some or all settings.
	 */
	public static function save( array $s ) {
		$now = self::within_limits( array_merge( self::settings(), array_intersect_key( $s, self::defaults() ) ) );
		update_option( self::OPTION, $now, true );
		self::$settings = null;
	}

	public static function forget() {
		self::$settings = null;
	}

	public static function on( $key ) {
		$s = self::settings();
		return ! empty( $s[ $key ] );
	}

	/** @return bool The sign-in extras should remember where people sign in from (for "only from a new device or address"). */
	public static function wants_seen() {
		return self::on( 'admin_login' ) && self::on( 'admin_login_new' );
	}

	public static function init() {
		add_action( 'update_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		add_action( 'add_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		$s = self::settings();
		add_action( 'doctorx_hardening_security_event', array( __CLASS__, 'event' ), 10, 4 );
		if ( $s['admin_login'] || $s['weekly'] ) {
			add_action( 'wp_login', array( __CLASS__, 'signed_in' ), 10, 2 ); // Before the sign-in extras note the address (priority 20).
		}
		if ( $s['lockout'] || $s['weekly'] ) {
			add_action( 'doctorx_hardening_address_paused', array( __CLASS__, 'paused' ), 10, 3 );
			add_action( 'doctorx_hardening_address_banned', array( __CLASS__, 'paused' ), 10, 3 );
		}
		if ( $s['lost_password'] ) {
			add_action( 'lostpassword_post', array( __CLASS__, 'lost_password' ), 20, 2 );
		}
		if ( $s['weekly'] ) {
			add_action( 'doctorx_hardening_daily', array( __CLASS__, 'maybe_weekly' ) );
		}
	}

	/**
	 * Is this person someone who runs the site?
	 *
	 * @param WP_User $user Person.
	 * @return bool
	 */
	private static function is_admin_user( $user ) {
		return $user instanceof WP_User && ( user_can( $user, 'manage_options' ) || ( is_multisite() && is_super_admin( $user->ID ) ) );
	}

	/* ------------------------------------------------------------------ sending */

	/**
	 * Send one security mail, if its kind is ticked and the hour's limit allows.
	 *
	 * @param string   $kind  A key of kinds().
	 * @param string   $title What happened, in a few words.
	 * @param string[] $lines The facts, plain, with no secret.
	 * @return bool Sent.
	 */
	public static function send( $kind, $title, array $lines ) {
		if ( ! self::on( $kind ) ) {
			return false;
		}
		$to = self::recipients();
		if ( ! $to ) {
			return false;
		}
		$hour  = (int) floor( time() / HOUR_IN_SECONDS );
		$flood = get_option( self::FLOOD, array() );
		$flood = is_array( $flood ) && isset( $flood['hour'] ) && (int) $flood['hour'] === $hour ? $flood : array( 'hour' => $hour, 'sent' => 0, 'held' => isset( $flood['held'] ) ? (int) $flood['held'] : 0 );
		$max   = (int) self::settings()['per_hour'];
		if ( (int) $flood['sent'] >= $max ) {
			$flood['held'] = (int) $flood['held'] + 1;
			update_option( self::FLOOD, $flood, false );
			return false;
		}
		$body   = array_map( 'strval', $lines );
		$body[] = '';
		/* translators: %s: date and time */
		$body[] = sprintf( __( 'When: %s', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) );
		/* translators: %s: web address */
		$body[] = sprintf( __( 'Site: %s', 'doctorx-hardening' ), home_url( '/' ) );
		if ( (int) $flood['held'] > 0 ) {
			$body[] = '';
			/* translators: 1: number of mails, 2: the limit */
			$body[] = sprintf( _n( '%1$d security mail was held back because of the limit of %2$d mails an hour.', '%1$d security mails were held back because of the limit of %2$d mails an hour.', (int) $flood['held'], 'doctorx-hardening' ), (int) $flood['held'], $max );
		}
		$body[] = '';
		/* translators: %s: address of the settings screen */
		$body[] = sprintf( __( 'Change which mails you get: %s', 'doctorx-hardening' ), admin_url( 'options-general.php?page=doctorx-hardening&tab=signin' ) );
		$site   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: 1: site name, 2: what happened */
		$sent = wp_mail( $to, sprintf( __( '[%1$s] Security: %2$s', 'doctorx-hardening' ), $site, $title ), implode( "\n", $body ) );
		$flood['sent'] = (int) $flood['sent'] + 1;
		if ( $sent ) {
			$flood['held'] = 0;
		}
		update_option( self::FLOOD, $flood, false );
		return (bool) $sent;
	}

	/* ------------------------------------------------------------------ what is listened to */

	/**
	 * Action doctorx_hardening_security_event: what other parts report.
	 *
	 * @param string   $kind    A short slug: breach_login, scan_issues, firewall_off, waf_burst...
	 * @param string   $subject What it is about, in a few words.
	 * @param string[] $lines   The facts, plain, with no secret.
	 * @param string   $level   'critical', 'high', 'medium' or 'low'.
	 */
	public static function event( $kind, $subject = '', $lines = array(), $level = 'medium' ) {
		$kind  = sanitize_key( (string) $kind );
		$lines = array_map( 'sanitize_text_field', array_map( 'strval', (array) $lines ) );
		$level = in_array( $level, self::LEVELS, true ) ? $level : 'medium';
		self::count( 'events', $kind );
		$map = array(
			'breach_login' => array( 'breach_login', __( 'a sign-in with a password from the breach lists', 'doctorx-hardening' ) ),
			'scan_issues'  => array( 'scan', __( 'the scan found issues', 'doctorx-hardening' ) ),
			'scan_failed'  => array( 'scan', __( 'the scan could not save its results', 'doctorx-hardening' ) ),
			'firewall_off' => array( 'firewall_off', __( 'the firewall was switched off', 'doctorx-hardening' ) ),
		);
		$tick  = isset( $map[ $kind ] ) ? $map[ $kind ][0] : 'other';
		$title = '' !== (string) $subject ? sanitize_text_field( (string) $subject ) : ( isset( $map[ $kind ] ) ? $map[ $kind ][1] : $kind );
		if ( isset( $map[ $kind ] ) && '' !== (string) $subject ) {
			$title = $map[ $kind ][1] . ' (' . $title . ')';
		}
		// The level picked for scan mails is for the issues it finds: a scan that could not save its results is always told.
		if ( 'scan' === $tick && 'scan_failed' !== $kind && ! self::at_least( $level, self::settings()['scan_level'] ) ) {
			return;
		}
		if ( 'other' === $tick && ! self::at_least( $level, self::settings()['other_level'] ) ) {
			return;
		}
		/* translators: %s: low, medium, high or critical */
		array_unshift( $lines, sprintf( __( 'Level: %s', 'doctorx-hardening' ), $level ), '' );
		self::send( $tick, $title, $lines );
	}

	/** @return bool Level $a is $b or higher. */
	private static function at_least( $a, $b ) {
		return array_search( $a, self::LEVELS, true ) >= array_search( $b, self::LEVELS, true );
	}

	/**
	 * Action wp_login: an administrator signed in (and the weekly count).
	 *
	 * @param string  $login User name.
	 * @param WP_User $user  Person.
	 */
	public static function signed_in( $login, $user = null ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$admin = self::is_admin_user( $user );
		self::count( 'sign_ins' );
		if ( $admin ) {
			self::count( 'admin_sign_ins' );
		}
		if ( ! $admin || ! self::on( 'admin_login' ) ) {
			return;
		}
		$ip  = DoctorX_Hardening_Guard::ip();
		$new = ! DoctorX_Hardening_Login_Extras::seen_before( $user->ID, $ip ) && ! DoctorX_Hardening_Login_Extras::known_device( $user );
		if ( self::on( 'admin_login_new' ) && ! $new ) {
			return;
		}
		$lines = array(
			/* translators: %s: a user name */
			sprintf( __( 'An administrator signed in: %s', 'doctorx-hardening' ), $user->user_login ),
			/* translators: %s: an internet address */
			sprintf( __( 'Address: %s', 'doctorx-hardening' ), $ip ),
		);
		if ( $new ) {
			$lines[] = __( 'This person had not signed in from this device or address before.', 'doctorx-hardening' );
		}
		$lines[] = '';
		$lines[] = __( 'If this was not them, change their password and sign them out everywhere (Users, their profile).', 'doctorx-hardening' );
		/* translators: %s: a user name */
		self::send( 'admin_login', sprintf( __( 'administrator %s signed in', 'doctorx-hardening' ), $user->user_login ), $lines );
	}

	/**
	 * Action doctorx_hardening_address_paused and doctorx_hardening_address_banned.
	 *
	 * @param string $ip    The address.
	 * @param int    $until Unix time the pause ends.
	 * @param string $why   Why, in words.
	 */
	public static function paused( $ip, $until = 0, $why = '' ) {
		self::count( 'lockouts' );
		$lines = array(
			/* translators: %s: an internet address */
			sprintf( __( 'Address: %s', 'doctorx-hardening' ), sanitize_text_field( (string) $ip ) ),
			/* translators: %s: date and time */
			sprintf( __( 'Paused until: %s', 'doctorx-hardening' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $until ) ),
		);
		if ( '' !== (string) $why ) {
			/* translators: %s: the reason, in words */
			$lines[] = sprintf( __( 'Why: %s', 'doctorx-hardening' ), sanitize_text_field( (string) $why ) );
		}
		$lines[] = '';
		$lines[] = __( 'To let it in sooner, or to trust it: Settings, Hardening, Sign-in and server.', 'doctorx-hardening' );
		/* translators: %s: an internet address */
		self::send( 'lockout', sprintf( __( 'address %s paused', 'doctorx-hardening' ), sanitize_text_field( (string) $ip ) ), $lines );
	}

	/**
	 * Action lostpassword_post: the lost-password form was used for an administrator.
	 *
	 * @param WP_Error      $errors    Errors so far.
	 * @param WP_User|false $user_data The account asked about.
	 */
	public static function lost_password( $errors, $user_data = false ) {
		if ( ! self::is_admin_user( $user_data ) || ( $errors instanceof WP_Error && $errors->has_errors() ) ) {
			return;
		}
		$lines = array(
			/* translators: %s: a user name */
			sprintf( __( 'A new password was asked for the administrator %s.', 'doctorx-hardening' ), $user_data->user_login ),
			/* translators: %s: an internet address */
			sprintf( __( 'Address: %s', 'doctorx-hardening' ), DoctorX_Hardening_Guard::ip() ),
			'',
			__( 'The link goes to their own email address. If nobody asked for it, it can be ignored.', 'doctorx-hardening' ),
		);
		/* translators: %s: a user name */
		self::send( 'lost_password', sprintf( __( 'password reset asked for %s', 'doctorx-hardening' ), $user_data->user_login ), $lines );
	}

	/**
	 * Called from the plugin's deactivation hook.
	 */
	public static function deactivated() {
		if ( ! self::on( 'deactivated' ) ) {
			return;
		}
		$who   = wp_get_current_user();
		$lines = array(
			$who && $who->exists()
				/* translators: %s: a user name */
				? sprintf( __( 'DoctorX Hardening was deactivated by %s.', 'doctorx-hardening' ), $who->user_login )
				: __( 'DoctorX Hardening was deactivated.', 'doctorx-hardening' ),
			/* translators: %s: an internet address */
			sprintf( __( 'Address: %s', 'doctorx-hardening' ), DoctorX_Hardening_Guard::ip() ),
			'',
			__( 'While it is off, its sign-in guard, firewall and mails do not work. Switch it on again under Plugins.', 'doctorx-hardening' ),
		);
		self::send( 'deactivated', __( 'DoctorX Hardening was deactivated', 'doctorx-hardening' ), $lines );
	}

	/* ------------------------------------------------------------------ weekly summary */

	/**
	 * Add one to a count of the weekly summary (only while it is ticked).
	 *
	 * @param string $what Which count.
	 * @param string $kind For 'events': which kind.
	 */
	private static function count( $what, $kind = '' ) {
		if ( ! self::on( 'weekly' ) ) {
			return;
		}
		$c = get_option( self::COUNTS, array() );
		$c = is_array( $c ) && isset( $c['since'] ) ? $c : array( 'since' => time() );
		if ( 'events' === $what ) {
			$c['events']          = isset( $c['events'] ) && is_array( $c['events'] ) ? $c['events'] : array();
			$c['events'][ $kind ] = ( isset( $c['events'][ $kind ] ) ? (int) $c['events'][ $kind ] : 0 ) + 1;
		} else {
			$c[ $what ] = ( isset( $c[ $what ] ) ? (int) $c[ $what ] : 0 ) + 1;
		}
		update_option( self::COUNTS, $c, false );
	}

	/**
	 * The weekly summary's lines.
	 *
	 * @return string[]
	 */
	public static function weekly_lines() {
		$c     = get_option( self::COUNTS, array() );
		$c     = is_array( $c ) && isset( $c['since'] ) ? $c : array( 'since' => time() - WEEK_IN_SECONDS );
		$since = (int) $c['since'];
		/**
		 * The weekly summary's counts. The firewall adds 'blocked' (requests blocked) and 'reasons' (reason => count),
		 * the scan adds 'scan_issues' (issues open now).
		 *
		 * @param array $counts 'since', 'sign_ins', 'admin_sign_ins', 'lockouts', 'events' (kind => count).
		 * @param int   $since  Unix time the counts started.
		 */
		$c     = apply_filters( 'doctorx_hardening_weekly_counts', $c, $since );
		$c     = is_array( $c ) ? $c : array();
		$n     = static function ( $k ) use ( $c ) {
			return isset( $c[ $k ] ) ? (int) $c[ $k ] : 0;
		};
		$lines = array();
		/* translators: 1: site name, 2: a date */
		$lines[] = sprintf( __( 'Security on %1$s since %2$s:', 'doctorx-hardening' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), wp_date( get_option( 'date_format' ), $since ) );
		$lines[] = '';
		/* translators: 1: number, 2: number */
		$lines[] = sprintf( __( 'Sign-ins: %1$d (by administrators: %2$d)', 'doctorx-hardening' ), $n( 'sign_ins' ), $n( 'admin_sign_ins' ) );
		/* translators: %d: number */
		$lines[] = sprintf( __( 'Addresses paused: %d', 'doctorx-hardening' ), $n( 'lockouts' ) );
		if ( isset( $c['blocked'] ) ) {
			/* translators: %d: number */
			$lines[] = sprintf( __( 'Requests blocked by the firewall: %d', 'doctorx-hardening' ), $n( 'blocked' ) );
			if ( ! empty( $c['reasons'] ) && is_array( $c['reasons'] ) ) {
				arsort( $c['reasons'] );
				foreach ( array_slice( $c['reasons'], 0, 5, true ) as $why => $count ) {
					$lines[] = '  ' . sanitize_text_field( (string) $why ) . ': ' . (int) $count;
				}
			}
		}
		if ( isset( $c['scan_issues'] ) ) {
			/* translators: %d: number */
			$lines[] = sprintf( __( 'Scan issues open: %d', 'doctorx-hardening' ), $n( 'scan_issues' ) );
		}
		if ( ! empty( $c['events'] ) && is_array( $c['events'] ) ) {
			$lines[] = '';
			$lines[] = __( 'Security events by kind:', 'doctorx-hardening' );
			arsort( $c['events'] );
			foreach ( $c['events'] as $kind => $count ) {
				$lines[] = '  ' . sanitize_key( (string) $kind ) . ': ' . (int) $count;
			}
		}
		return $lines;
	}

	/**
	 * The daily task: on Mondays (the site's own day), once a week, the summary goes out and the counts start again.
	 * A quiet site whose daily task did not run on a Monday gets it at the next run once eight days have passed.
	 *
	 * @param bool $force Send now whatever the day (tests, "send a test").
	 * @return bool Sent.
	 */
	public static function maybe_weekly( $force = false ) {
		if ( ! self::on( 'weekly' ) ) {
			return false;
		}
		$now   = new DateTimeImmutable( 'now', wp_timezone() );
		$week  = $now->format( 'o-W' );
		$c     = get_option( self::COUNTS, array() );
		$since = is_array( $c ) && isset( $c['since'] ) ? (int) $c['since'] : 0;
		$due   = '1' === $now->format( 'N' ) || ( $since > 0 && $since < time() - 8 * DAY_IN_SECONDS );
		if ( ! $force && ( ! $due || get_option( self::WEEK ) === $week ) ) {
			return false;
		}
		update_option( self::WEEK, $week, false );
		$sent = self::send( 'weekly', __( 'weekly summary', 'doctorx-hardening' ), self::weekly_lines() );
		update_option( self::COUNTS, array( 'since' => time() ), false );
		return $sent;
	}
}
