<?php
/**
 * Two-step sign-in: after the right password, a six-digit code from an authenticator app.
 *
 * Each person switches it on for their own account (Users → Two-step sign-in). From then on:
 *
 *   - a sign-in form that takes their password sends them to a second page that asks for the
 *     code. No sign-in cookie is set until the code is right;
 *   - a code works once; five wrong codes in fifteen minutes lock the second step until the
 *     oldest of the five is fifteen minutes old, and twenty in 24 hours until the oldest of
 *     the twenty is a day old. A right code does not wipe the day's count; a new password
 *     does. The person is told by email at the first wrong code after a right password
 *     (somebody may have their password);
 *   - ten backup codes, each good once, stand in for a lost phone, and still work after the
 *     site's security keys are changed (when codes from the app no longer can);
 *   - doors that take the account password without a browser (XML-RPC, a script) are refused
 *     for this account; apps use an application password, which WordPress checks by itself
 *     and which is its own key;
 *   - an administrator can switch it off for somebody who is locked out, and a line in
 *     wp-config.php switches it off for everybody (DOCTORX_HARDENING_NO_TWO_STEP); while that
 *     line is there, a person can switch their own off without a code;
 *   - not on a multisite network in this version: a sign-in on one site of a network is good
 *     for all of them, and the switch is per site.
 *
 * The secret is kept encrypted with a key made from the site's security keys. On most sites
 * those are lines in wp-config.php, outside the database, and there a copy of the database
 * alone does not give the secret away (keys_in_database() tells the settings screen when a
 * site keeps them in the database instead). The price: when
 * those keys are changed, no app code can be checked any more. That is noticed, each person
 * is told, and a backup code signs them in to set it up again. Backup codes are kept as
 * hashes that do not depend on those keys. Nothing leaves the site: the QR code is drawn in
 * the browser.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Two_Step {

	// The leading underscore marks them as the plugin's own: screens and plugins that let people
	// edit "custom fields" of a user by name leave such names alone.
	const META_SECRET  = '_drxh_totp';
	const META_ON      = '_drxh_totp_on';
	const META_LAST    = '_drxh_totp_last';
	const META_CODES   = '_drxh_totp_codes';
	const META_PENDING = '_drxh_totp_pending';
	const META_FAILS   = '_drxh_totp_fails';
	const META_TOLD    = '_drxh_totp_told';
	const META_TOLD_L  = '_drxh_totp_told_lock';

	/** Option: a mark of the key secrets are sealed with, to notice when the site's security keys change. */
	const KEY_STATE = 'doctorx_hardening_two_step_key';

	/** Option: the request that is telling people about changed keys, and how far it got. */
	const TELLING = 'doctorx_hardening_two_step_telling';

	const SLUG      = 'drxh-two-step'; // The screen's address, with the plugin's four-letter prefix.
	const MAX_WRONG = 5;
	const WINDOW    = 900;
	const DAY_MAX   = 20;
	const ASK_FOR   = 600;

	/** True while wp_signon() is checking a password (the only caller that then sets a sign-in cookie). */
	private static $signon = false;

	/** The account WordPress itself has just accepted an application password for (0 = none). */
	private static $app_password = 0;

	/** "Remember me" as wp_signon() was given it by the form that called it (null = not said). */
	private static $remember = null;

	/** The account whose profile screen shows the administrator's "switch it off" button (0 = none). */
	private static $reset_for = array();

	/** How the code page of this request was passed: 'app', 'backup' or 'mail' ('' = not passed here). */
	public static $passed_by = '';

	/** A page of the website itself that the buttons go back to (the two-step panel on the website: '' = this plugin's own screen). */
	public static $back_to = '';

	/** True where two-step sign-in is off and only the emailed code of a doubtful sign-in is asked (see init_mail_step()). */
	private static $mail_step_only = false;

	/** Every user-meta key this class writes (for the uninstaller). */
	public static function meta_keys() {
		return array( self::META_SECRET, self::META_ON, self::META_LAST, self::META_CODES, self::META_PENDING, self::META_FAILS, self::META_TOLD, self::META_TOLD_L );
	}

	/** @return bool Whether two-step sign-in can be used on this site at all (not on a multisite network in this version). */
	public static function available() {
		/**
		 * Switch two-step sign-in off for the whole site from code (a staging copy, say). It
		 * cannot be switched on this way where it is not offered: never on a multisite network.
		 *
		 * @param bool $available True.
		 */
		return ! is_multisite() && (bool) apply_filters( 'doctorx_hardening_two_step_available', true );
	}

	/**
	 * Why nobody is asked for a code on this site right now.
	 *
	 * @return string '' (people are asked), 'network' (a multisite network), 'code' (other code
	 *                on the site switched it off), 'switch' (unticked on Settings → Hardening)
	 *                or 'line' (the line in wp-config.php).
	 */
	public static function stopped_why() {
		if ( is_multisite() ) {
			return 'network';
		}
		if ( ! self::available() ) {
			return 'code';
		}
		if ( ! DoctorX_Hardening::is_on( 'two_step' ) ) {
			return 'switch';
		}
		return self::bypassed() ? 'line' : '';
	}

	/**
	 * The same, in a sentence for a screen.
	 *
	 * @param string $why As stopped_why() returns it.
	 * @return string
	 */
	public static function stopped_words( $why ) {
		$words = array(
			'network' => __( 'It is not offered on a multisite network in this version.', 'doctorx-hardening' ),
			'code'    => __( 'Other code on this site switches it off (a plugin, the theme, or a line a developer added). Whoever built the site can say which.', 'doctorx-hardening' ),
			'switch'  => __( 'It is switched off for everybody on Settings → Hardening.', 'doctorx-hardening' ),
			'line'    => __( 'A line in wp-config.php (DOCTORX_HARDENING_NO_TWO_STEP) switches it off for everybody.', 'doctorx-hardening' ),
		);
		return isset( $words[ $why ] ) ? $words[ $why ] : '';
	}

	/**
	 * Are the site's security keys kept in the database itself (wp-config.php has none, or
	 * still has the sample lines)? Then a copy of the database holds both the sealed secrets
	 * and the key to them.
	 *
	 * @return bool
	 */
	public static function keys_in_database() {
		$key  = get_site_option( 'auth_key' );
		$salt = get_site_option( 'auth_salt' );
		return is_string( $key ) && '' !== $key && is_string( $salt ) && '' !== $salt && wp_salt( 'auth' ) === $key . $salt;
	}

	/** Hooked up only where two-step sign-in is offered: the caller asks available() first. */
	public static function init() {
		add_action( 'after_password_reset', array( __CLASS__, 'new_password' ) );
		add_action( 'profile_update', array( __CLASS__, 'profile_updated' ), 10, 2 );
		add_action( 'wp_set_password', array( __CLASS__, 'password_set' ), 10, 3 );
		add_filter( 'secure_signon_cookie', array( __CLASS__, 'note_remember' ), 10, 2 );
		add_filter( 'login_display_language_dropdown', array( __CLASS__, 'no_language_menu' ) );
		add_action( 'wp_authenticate', array( __CLASS__, 'note_signon' ), 1 );
		add_action( 'wp_login', array( __CLASS__, 'signon_over' ), 1 );
		add_action( 'wp_login_failed', array( __CLASS__, 'signon_over' ), 1 );
		add_filter( 'authenticate', array( __CLASS__, 'before_password' ), 0 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'note_app_password' ) );
		// Last of all: whatever else has a say about this sign-in (a block on the account, a limit on tries) has had it.
		add_filter( 'authenticate', array( __CLASS__, 'after_password' ), PHP_INT_MAX - 100, 3 );
		add_action( 'login_form_drxh2fa', array( __CLASS__, 'challenge_page' ) );
		add_action( 'login_init', array( __CLASS__, 'watch_key' ) );
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'watch_key' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'login_notes' ) );
		if ( is_admin() ) {
			add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
			foreach ( array( 'start', 'cancel', 'confirm', 'codes', 'off', 'reset' ) as $do ) {
				add_action( 'admin_post_drxh_2fa_' . $do, array( __CLASS__, 'do_' . $do ) );
			}
			add_action( 'show_user_profile', array( __CLASS__, 'profile_note' ) );
			add_action( 'edit_user_profile', array( __CLASS__, 'profile_note' ) );
			add_action( 'admin_footer', array( __CLASS__, 'reset_form' ) );
			add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		}
	}

	/**
	 * Where two-step sign-in is switched off or not offered (a multisite network), the sign-in
	 * extras can still ask a doubtful sign-in for a code sent by email: only the page that asks
	 * for it is hooked up, and nobody is asked for a code from an app.
	 */
	public static function init_mail_step() {
		if ( has_action( 'login_form_drxh2fa', array( __CLASS__, 'challenge_page' ) ) ) {
			return; // Two-step sign-in is hooked up already: it asks for the emailed code itself.
		}
		self::$mail_step_only = true;
		add_filter( 'secure_signon_cookie', array( __CLASS__, 'note_remember' ), 10, 2 );
		add_filter( 'login_display_language_dropdown', array( __CLASS__, 'no_language_menu' ) );
		add_action( 'wp_authenticate', array( __CLASS__, 'note_signon' ), 1 );
		add_action( 'wp_login', array( __CLASS__, 'signon_over' ), 1 );
		add_action( 'wp_login_failed', array( __CLASS__, 'signon_over' ), 1 );
		add_filter( 'authenticate', array( __CLASS__, 'before_password' ), 0 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'note_app_password' ) );
		add_filter( 'authenticate', array( __CLASS__, 'after_password' ), PHP_INT_MAX - 100, 3 );
		add_action( 'login_form_drxh2fa', array( __CLASS__, 'challenge_page' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'login_notes' ) );
	}

	/* --------------------------------------------------------------- keeping secrets */

	/** The key secrets are sealed with: made from this site's security keys. */
	private static function key() {
		return sodium_crypto_generichash( wp_salt( 'auth' ) . '|doctorx-hardening-two-step', '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES );
	}

	/**
	 * Encrypt something for the database.
	 *
	 * @param string $plain What to keep.
	 * @return string
	 */
	private static function seal( $plain ) {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return 'v1:' . base64_encode( $nonce . sodium_crypto_secretbox( (string) $plain, $nonce, self::key() ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Read it back.
	 *
	 * @param string $sealed As seal() returned it.
	 * @return string '' when it cannot be opened (for example after the site's security keys changed).
	 */
	private static function unseal( $sealed ) {
		$sealed = (string) $sealed;
		if ( 0 !== strpos( $sealed, 'v1:' ) ) {
			return '';
		}
		$raw = base64_decode( substr( $sealed, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return '';
		}
		$plain = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::key() );
		return false === $plain ? '' : $plain;
	}

	/**
	 * A backup code as it is kept: a hash. The codes are long and random (about 79 bits), so a
	 * plain hash cannot be worked backwards, and it is deliberately not tied to the site's
	 * security keys: backup codes are the way in after those keys are changed.
	 *
	 * @param int    $user_id Whose code.
	 * @param string $code    The code, as clean_backup_code() returns it.
	 * @return string
	 */
	private static function code_hash( $user_id, $code ) {
		return hash( 'sha256', 'doctorx-hardening backup code|' . (int) $user_id . '|' . (string) $code );
	}

	/** A mark of the sealing key that gives nothing of the key away. */
	private static function key_mark() {
		return hash_hmac( 'sha256', 'doctorx-hardening key mark', self::key() );
	}

	/** Remember which key secrets are sealed with (the first time anybody sets up). */
	private static function mark_key() {
		$st = get_option( self::KEY_STATE );
		if ( ! is_array( $st ) || empty( $st['mark'] ) ) {
			update_option( self::KEY_STATE, array( 'mark' => self::key_mark(), 'changed' => 0, 'place' => self::place_mark( self::site_address() ) ), false );
		}
	}

	/**
	 * The address this site is set to (Settings → General, or WP_HOME in wp-config.php), as it
	 * is before a plugin adds a language to it: the same on every page of the site.
	 *
	 * @return string
	 */
	private static function site_address() {
		return (string) get_option( 'home' );
	}

	/**
	 * A site's place as it is compared: the host of its address in small letters, without a
	 * leading "www." (with or without it, it is the same site), and the folder it lives in
	 * (a test copy often sits in a folder of the same domain). Neither "http" nor "https" is
	 * part of it.
	 *
	 * @param string $url Address.
	 * @return string '' when the address names no host.
	 */
	private static function place_of( $url ) {
		$host = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_HOST ) );
		$host = 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
		$port = (int) wp_parse_url( (string) $url, PHP_URL_PORT );
		return '' === $host ? '' : $host . ( $port > 0 ? ':' . $port : '' ) . rtrim( (string) wp_parse_url( (string) $url, PHP_URL_PATH ), '/' );
	}

	/**
	 * What is kept of a site's place: a mark made from it, not the address itself. A copy of a
	 * site is usually made by loading the database and replacing the old address with the new
	 * one everywhere in it; an address kept as text would be replaced with the rest, and the
	 * copy would look like the site itself. A mark is not an address, and stays.
	 *
	 * @param string $url Address.
	 * @return string '' when the address names no host.
	 */
	private static function place_mark( $url ) {
		$place = self::place_of( $url );
		return '' === $place ? '' : md5( 'doctorx-hardening place|' . $place );
	}

	/**
	 * Write down how far the telling got (straight to the database: the row is this job's own
	 * lock, read and written without WordPress's copy of the options in between).
	 *
	 * @param array $job at, last, told, missed, for.
	 */
	private static function telling_save( array $job ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s", maybe_serialize( $job ), self::TELLING ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Notice that the site's security keys were changed (people do that after a break-in, and
	 * some hosts and plugins do it on a schedule). From then on no app code can be checked.
	 * Everybody with two-step sign-in is told once, with the way back in.
	 */
	public static function watch_key() {
		global $wpdb;
		$st = get_option( self::KEY_STATE );
		if ( ! is_array( $st ) || empty( $st['mark'] ) ) {
			return; // Nobody has set up yet.
		}
		$now  = self::key_mark();
		$here = self::place_mark( self::site_address() );
		$was  = isset( $st['place'] ) ? (string) $st['place'] : '';
		if ( '' === $here ) {
			// This request cannot say where the site lives (a command-line run on a site whose
			// wp-config.php makes its address from the request): nothing is concluded from here.
			return;
		}
		if ( hash_equals( (string) $st['mark'], $now ) ) {
			// The same keys. The place is kept up to date, so that a site that moved while its keys
			// stayed (it went live from a temporary address, it changed its domain) is not taken for
			// a copy of itself the day its keys do change. Written only when the place itself differs:
			// "http" or "https", with or without "www.", is the same place and costs no write.
			// The names of people who could not be told at the last change are dropped after thirty days.
			$old_names = ! empty( $st['names'] ) && ! empty( $st['changed'] ) && (int) $st['changed'] < time() - 30 * DAY_IN_SECONDS;
			if ( $was !== $here || $old_names ) {
				$st['place'] = $here;
				if ( $old_names ) {
					$st['names'] = array();
				}
				update_option( self::KEY_STATE, $st, false );
			}
			return;
		}
		// One request does the telling; a second one arriving meanwhile stands back, and takes over only
		// when the first has not moved for a quarter of an hour. The row is claimed in one statement:
		// of two requests at the same moment, one gets it.
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::TELLING ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$old = null === $raw ? array() : maybe_unserialize( $raw );
		$old = is_array( $old ) ? $old : array( 'at' => (int) $old );
		$job = array(
			'at'     => isset( $old['at'] ) ? (int) $old['at'] : 0,
			'last'   => isset( $old['last'] ) ? (int) $old['last'] : 0,
			'told'   => isset( $old['told'] ) ? (int) $old['told'] : 0,
			'missed' => isset( $old['missed'] ) ? (int) $old['missed'] : 0,
			'for'    => isset( $old['for'] ) ? (string) $old['for'] : '',
			'names'  => isset( $old['names'] ) && is_array( $old['names'] ) ? array_map( 'strval', $old['names'] ) : array(),
		);
		if ( $job['at'] > time() - 15 * MINUTE_IN_SECONDS ) {
			return;
		}
		if ( $job['for'] !== $now ) {
			// What an earlier run got done was for another change of keys.
			$job = array( 'at' => 0, 'last' => 0, 'told' => 0, 'missed' => 0, 'for' => $now, 'names' => array() );
		}
		$job['at'] = time();
		$mine      = null === $raw
			? $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} ( option_name, option_value, autoload ) VALUES ( %s, %s, 'no' )", self::TELLING, maybe_serialize( $job ) ) ) // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			: $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", maybe_serialize( $job ), self::TELLING, $raw ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( ! $mine ) {
			return;
		}
		// A copy of the database loaded onto another address or into another folder (a staging copy)
		// has other keys too, but nothing changed for the people on the real site: they are not
		// written to from the copy.
		$copy = '' !== $was && $was !== $here;
		while ( ! $copy ) {
			// After the last person done: a run that died half-way goes on from there. (Only somebody
			// whose mail had gone when the run died, before that was written down, is written to again.)
			$ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND user_id > %d ORDER BY user_id LIMIT 200", self::META_ON, $job['last'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			foreach ( $ids as $id ) {
				$id = (int) $id;
				if ( self::is_on( $id ) && ! self::readable( $id ) ) {
					$sent = self::tell(
						$id,
						__( 'Your sign-in codes need setting up again', 'doctorx-hardening' ),
						/* translators: %s: address of the site */
						sprintf( __( 'This is about your account at %s. The site\'s security keys were changed. That is a normal safety step, but it means the codes from your authenticator app can no longer be checked there. To sign in, type your password and then one of your backup codes. Then set two-step sign-in up again under Users (or Profile) → Two-step sign-in. If you do not have your backup codes, ask an administrator of the site to switch two-step sign-in off for your account. If you are the only administrator, your web host can help (the file readme.txt of the DoctorX Hardening plugin says how, under "I lost my phone and my backup codes" (it lies in the plugin\'s folder on the server, usually wp-content/plugins/doctorx-hardening)).', 'doctorx-hardening' ), home_url( '/' ) )
					);
					++$job[ $sent ? 'told' : 'missed' ];
					if ( ! $sent && count( $job['names'] ) < 20 ) {
						$job['names'][] = self::name_of( $id ); // For the settings screen: whom to tell by other means.
					}
				}
				$job['last'] = $id;
				$job['at']   = time();
				self::telling_save( $job );
			}
			if ( count( $ids ) < 200 ) {
				break;
			}
		}
		// Only now is the change marked as dealt with.
		update_option( self::KEY_STATE, array( 'mark' => $now, 'changed' => time(), 'place' => $here, 'told' => $job['told'], 'missed' => $job['missed'], 'names' => $job['names'], 'copy' => $copy ? 1 : 0 ), false );
		delete_option( self::TELLING );
		wp_cache_delete( self::TELLING, 'options' );
	}

	/**
	 * When the site's security keys were last seen to have changed.
	 *
	 * @return int Unix time; 0 = never.
	 */
	public static function key_changed_at() {
		$st = get_option( self::KEY_STATE );
		return is_array( $st ) && ! empty( $st['changed'] ) ? (int) $st['changed'] : 0;
	}

	/**
	 * What was done about it then.
	 *
	 * @return array told (how many people were written to), missed (how many the mail system
	 *               refused), names (of up to twenty of those), copy (bool: the site's address
	 *               had changed too, as on a copy of a site, and nobody was written to).
	 */
	public static function key_change_result() {
		$st = get_option( self::KEY_STATE );
		$st = is_array( $st ) ? $st : array();
		return array( 'told' => isset( $st['told'] ) ? (int) $st['told'] : 0, 'missed' => isset( $st['missed'] ) ? (int) $st['missed'] : 0, 'names' => isset( $st['names'] ) && is_array( $st['names'] ) ? array_map( 'strval', $st['names'] ) : array(), 'copy' => ! empty( $st['copy'] ) );
	}

	/**
	 * A person as an administrator would look them up: the name they show, and the name they sign in with.
	 *
	 * @param int $user_id User.
	 * @return string
	 */
	public static function name_of( $user_id ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return '#' . (int) $user_id;
		}
		return (string) $user->display_name === (string) $user->user_login ? (string) $user->user_login : $user->display_name . ' (' . $user->user_login . ')';
	}

	/**
	 * A list of names in one line, with how many more there are when not all are named.
	 *
	 * @param string[] $names The names at hand.
	 * @param int      $all   How many people there are in all.
	 * @return string
	 */
	public static function names_line( array $names, $all ) {
		$more = max( 0, (int) $all - count( $names ) );
		$line = implode( ', ', $names );
		if ( $more > 0 ) {
			/* translators: 1: a list of names, 2: how many more people there are */
			$line = '' === $line ? (string) $more : sprintf( _n( '%1$s, and %2$d more', '%1$s, and %2$d more', $more, 'doctorx-hardening' ), $line, $more );
		}
		return $line;
	}

	/* ------------------------------------------------------------- one person's state */

	/** @return bool Whether the line in wp-config.php that switches two-step sign-in off for everybody is there. */
	public static function bypassed() {
		return defined( 'DOCTORX_HARDENING_NO_TWO_STEP' ) && DOCTORX_HARDENING_NO_TWO_STEP;
	}

	/**
	 * Has this person switched two-step sign-in on (whatever the site-wide bypass says)?
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function is_on( $user_id ) {
		return (int) get_user_meta( (int) $user_id, self::META_ON, true ) > 0 && '' !== (string) get_user_meta( (int) $user_id, self::META_SECRET, true );
	}

	/**
	 * Is the second step asked of this person at sign-in right now?
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function asked_of( $user_id ) {
		return self::available() && ! self::bypassed() && self::is_on( $user_id );
	}

	/**
	 * Can this person's secret still be read? Not after the site's security keys were changed:
	 * then only a backup code signs them in, and they set up again.
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function readable( $user_id ) {
		return '' !== self::unseal( (string) get_user_meta( (int) $user_id, self::META_SECRET, true ) );
	}

	/**
	 * The key being set up and not yet confirmed ('' = none, or it can no longer be read).
	 *
	 * @param int $user_id User.
	 * @return string
	 */
	public static function pending_secret( $user_id ) {
		return self::unseal( (string) get_user_meta( (int) $user_id, self::META_PENDING, true ) );
	}

	/**
	 * The backup codes waiting to be shown once, taken (a second call has none).
	 *
	 * @param int $user_id User.
	 * @return string[]
	 */
	public static function take_shown_codes( $user_id ) {
		$show = DoctorX_Hardening_Hold::take_for( (int) $user_id, 'show' );
		return null !== $show ? array_values( array_filter( explode( ' ', self::unseal( (string) $show ) ) ) ) : array();
	}

	/** @return int How many backup codes this person has left (each is a row of its own). */
	public static function codes_left( $user_id ) {
		return count( array_filter( (array) get_user_meta( (int) $user_id, self::META_CODES, false ), 'is_string' ) );
	}

	/**
	 * Switch it on for a person: the secret they have just proven they hold, and fresh backup codes.
	 *
	 * @param int    $user_id User.
	 * @param string $secret  Base32 secret.
	 * @return string[] The backup codes, to be shown once.
	 */
	public static function switch_on( $user_id, $secret ) {
		$user_id = (int) $user_id;
		self::mark_key();
		update_user_meta( $user_id, self::META_SECRET, self::seal( $secret ) );
		update_user_meta( $user_id, self::META_ON, time() );
		update_user_meta( $user_id, self::META_LAST, 0 );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_FAILS );
		// Whoever is signed in to this account somewhere else got in with the password alone: they are signed out.
		if ( (int) get_current_user_id() === $user_id && class_exists( 'WP_Session_Tokens' ) ) {
			WP_Session_Tokens::get_instance( $user_id )->destroy_others( wp_get_session_token() );
		}
		$codes = self::new_codes( $user_id );
		/**
		 * Two-step sign-in was switched on or off for one person ('on' or 'off'). The activity record listens.
		 *
		 * @param int    $user_id Whose.
		 * @param string $what    'on', 'off', or 'codes' (new backup codes were made).
		 */
		do_action( 'doctorx_hardening_two_step_switched', $user_id, 'on' );
		return $codes;
	}

	/**
	 * Replace a person's backup codes.
	 *
	 * @param int $user_id User.
	 * @return string[] The new codes, to be shown once.
	 */
	public static function new_codes( $user_id ) {
		$user_id = (int) $user_id;
		$codes   = DoctorX_Hardening_TOTP::new_backup_codes();
		delete_user_meta( $user_id, self::META_CODES );
		foreach ( $codes as $code ) {
			// One row each, so that using a code up is one DELETE: the same code sent twice at the same moment works once.
			add_user_meta( $user_id, self::META_CODES, self::code_hash( $user_id, DoctorX_Hardening_TOTP::clean_backup_code( $code ) ) );
		}
		return $codes;
	}

	/**
	 * Switch it off for a person and forget everything kept for it.
	 *
	 * @param int $user_id User.
	 */
	public static function switch_off( $user_id ) {
		$was = self::is_on( $user_id );
		foreach ( self::meta_keys() as $key ) {
			delete_user_meta( (int) $user_id, $key );
		}
		if ( $was ) {
			/** This action is documented in switch_on(). */
			do_action( 'doctorx_hardening_two_step_switched', (int) $user_id, 'off' );
		}
	}

	/**
	 * Is a typed code right for this person, now? A code from the app works once; a backup
	 * code is used up. This only answers the question: callers that take codes from a visitor
	 * go through try_code(), which counts the wrong ones.
	 *
	 * @param int    $user_id   User.
	 * @param string $typed     What they typed.
	 * @param int    $time      Unix time (0 = now).
	 * @param bool   $backup_ok Whether a backup code will do.
	 * @return string 'app', 'backup', or '' when it is not right.
	 */
	public static function accept( $user_id, $typed, $time = 0, $backup_ok = true ) {
		global $wpdb;
		$user_id = (int) $user_id;
		$typed   = trim( (string) $typed );
		$digits  = (string) preg_replace( '/[\s-]+/', '', $typed ); // Some apps show the code as "123 456" or "123-456".
		if ( DoctorX_Hardening_Mail_Code::$signin && DoctorX_Hardening_Mail_Code::looks( $typed ) ) {
			return DoctorX_Hardening_Mail_Code::take( $user_id, $typed ) ? 'mail' : ''; // A code sent by email (only where that is switched on).
		}
		if ( preg_match( '/^\d{6}$/', $digits ) ) {
			$secret = self::unseal( (string) get_user_meta( $user_id, self::META_SECRET, true ) );
			$step   = '' !== $secret ? DoctorX_Hardening_TOTP::check( $secret, $digits, $time > 0 ? (int) $time : time(), (int) get_user_meta( $user_id, self::META_LAST, true ) ) : 0;
			if ( $step <= 0 ) {
				return '';
			}
			if ( ! metadata_exists( 'user', $user_id, self::META_LAST ) ) {
				add_user_meta( $user_id, self::META_LAST, 0, true );
			}
			// Claimed in one statement: the same code sent twice at the same moment is accepted once.
			$mine = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_value = %d WHERE user_id = %d AND meta_key = %s AND CAST( meta_value AS UNSIGNED ) < %d", $step, $user_id, self::META_LAST, $step ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			wp_cache_delete( $user_id, 'user_meta' );
			return $mine ? 'app' : '';
		}
		$code = DoctorX_Hardening_TOTP::clean_backup_code( $typed );
		$wf   = self::wordfence_code( $typed );
		if ( ( '' === $code && '' === $wf ) || ! $backup_ok ) {
			return '';
		}
		// A recovery code carried over from Wordfence (sixteen letters and digits from 0-9 and a-f) is kept as "wf:" and the
		// code. Such a code can also have the shape of one of our own codes, so both are tried, each with the same one-row delete.
		$gone = 0;
		foreach ( array_filter( array( $code, '' !== $wf ? 'wf:' . $wf : '' ) ) as $one ) {
			$gone = $wpdb->delete( $wpdb->usermeta, array( 'user_id' => $user_id, 'meta_key' => self::META_CODES, 'meta_value' => self::code_hash( $user_id, $one ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.SlowDBQuery
			if ( $gone ) {
				break;
			}
		}
		wp_cache_delete( $user_id, 'user_meta' );
		return $gone ? 'backup' : '';
	}

	/**
	 * A recovery code from Wordfence, cleaned: Wordfence shows sixteen characters from 0-9 and a-f,
	 * often in groups of four ("1a2b 3c4d 5e6f 7a8b").
	 *
	 * @param string $typed What was typed.
	 * @return string The sixteen characters in small letters, or '' when it is not one.
	 */
	public static function wordfence_code( $typed ) {
		$code = strtolower( (string) preg_replace( '/[\s-]+/', '', (string) $typed ) );
		return preg_match( '/^[a-f0-9]{16}$/', $code ) ? $code : '';
	}

	/**
	 * Carry a person's authenticator over from Wordfence (the import of Wordfence's settings). The
	 * secret is sealed as our own are; the recovery codes are kept as hashes, one row each, so each
	 * works once as a backup code. Nobody who already has two-step sign-in here is touched.
	 *
	 * @param int      $user_id User.
	 * @param string   $secret  Base32 secret.
	 * @param string[] $codes   Wordfence recovery codes (sixteen characters from 0-9 and a-f each).
	 * @return bool Whether it was carried over.
	 */
	public static function import_secret( $user_id, $secret, array $codes ) {
		$user_id = (int) $user_id;
		$secret  = strtoupper( (string) $secret );
		if ( $user_id <= 0 || ! get_userdata( $user_id ) || self::is_on( $user_id ) || '' === DoctorX_Hardening_TOTP::base32_decode( $secret ) ) {
			return false;
		}
		self::mark_key();
		update_user_meta( $user_id, self::META_SECRET, self::seal( $secret ) );
		update_user_meta( $user_id, self::META_ON, time() );
		update_user_meta( $user_id, self::META_LAST, 0 );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_FAILS );
		delete_user_meta( $user_id, self::META_CODES );
		foreach ( $codes as $code ) {
			$code = self::wordfence_code( $code );
			if ( '' !== $code ) {
				add_user_meta( $user_id, self::META_CODES, self::code_hash( $user_id, 'wf:' . $code ) );
			}
		}
		/** This action is documented in switch_on(). */
		do_action( 'doctorx_hardening_two_step_switched', $user_id, 'on' );
		return true;
	}

	/* ------------------------------------------------------------------ wrong codes */

	/**
	 * Could this be a code at all (six digits, or the shape of a backup code)? Anything else
	 * is a slip of the fingers: it cannot be right, so it is not counted against anybody.
	 *
	 * @param string $typed     What was typed.
	 * @param bool   $backup_ok Whether a backup code will do here.
	 * @return bool
	 */
	public static function looks_like_code( $typed, $backup_ok = true ) {
		return (bool) preg_match( '/^\d{6}$/', (string) preg_replace( '/[\s-]+/', '', (string) $typed ) ) || ( $backup_ok && ( '' !== DoctorX_Hardening_TOTP::clean_backup_code( $typed ) || '' !== self::wordfence_code( $typed ) ) ) || ( DoctorX_Hardening_Mail_Code::$signin && DoctorX_Hardening_Mail_Code::looks( $typed ) );
	}

	/**
	 * Is this a six-digit code from the app, typed for an account whose secret can no longer be
	 * read (the site's security keys changed)? It cannot be checked, so it is not counted.
	 *
	 * @param int    $user_id User.
	 * @param string $typed   What they typed.
	 * @return bool
	 */
	public static function stale_app_code( $user_id, $typed ) {
		return (bool) preg_match( '/^\d{6}$/', (string) preg_replace( '/[\s-]+/', '', (string) $typed ) ) && self::is_on( $user_id ) && ! self::readable( $user_id );
	}

	/**
	 * How many wrong codes are written down for this person in the last while. Counted by the
	 * database itself, never from a cached copy: two requests at the same moment must not both
	 * read "four".
	 *
	 * @param int $user_id User.
	 * @param int $seconds How far back (fifteen minutes unless said).
	 * @return int
	 */
	private static function tries( $user_id, $seconds = self::WINDOW ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s AND CAST( meta_value AS UNSIGNED ) > %d", (int) $user_id, self::META_FAILS, time() - (int) $seconds ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Is the second step locked for this person right now, and which lock is it?
	 *
	 * @param int $user_id User.
	 * @return string '' (open), 'short' (five wrong codes in fifteen minutes) or 'day' (twenty in a day).
	 */
	public static function lock_kind( $user_id ) {
		if ( self::tries( $user_id, DAY_IN_SECONDS ) >= self::DAY_MAX ) {
			return 'day';
		}
		return self::tries( $user_id ) >= self::MAX_WRONG ? 'short' : '';
	}

	/**
	 * Is the second step locked for this person right now?
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function locked( $user_id ) {
		return '' !== self::lock_kind( $user_id );
	}

	/**
	 * The time of this person's n-th newest wrong code.
	 *
	 * @param int $user_id User.
	 * @param int $n       Which one, counting from the newest.
	 * @return int Unix time; 0 when there are fewer.
	 */
	private static function nth_try( $user_id, $n ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT CAST( meta_value AS UNSIGNED ) FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s ORDER BY CAST( meta_value AS UNSIGNED ) DESC LIMIT 1 OFFSET %d", (int) $user_id, self::META_FAILS, max( 0, (int) $n - 1 ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * When the lock on this person's second step opens by itself: when the oldest of the wrong
	 * codes that hold it has grown old enough. Rounded up to the full minute, so that the time
	 * people are told is one at which it is open.
	 *
	 * @param int $user_id User.
	 * @return int Unix time; 0 when it is not locked.
	 */
	public static function lock_until( $user_id ) {
		$until = 0;
		if ( self::tries( $user_id, DAY_IN_SECONDS ) >= self::DAY_MAX ) {
			$until = self::nth_try( $user_id, self::DAY_MAX ) + DAY_IN_SECONDS;
		}
		if ( self::tries( $user_id ) >= self::MAX_WRONG ) {
			$until = max( $until, self::nth_try( $user_id, self::MAX_WRONG ) + self::WINDOW );
		}
		return $until > 0 ? (int) ( ceil( $until / MINUTE_IN_SECONDS ) * MINUTE_IN_SECONDS ) : 0;
	}

	/**
	 * A moment as people read it, in the site's own time zone: the time alone when it is today,
	 * the date and the time otherwise.
	 *
	 * @param int $at Unix time.
	 * @return string
	 */
	public static function when_words( $at ) {
		$time = wp_date( (string) get_option( 'time_format' ), (int) $at );
		if ( wp_date( 'Y-m-d', (int) $at ) === wp_date( 'Y-m-d' ) ) {
			return (string) $time;
		}
		/* translators: 1: date, 2: time */
		return sprintf( __( '%1$s at %2$s', 'doctorx-hardening' ), wp_date( (string) get_option( 'date_format' ), (int) $at ), $time );
	}

	/**
	 * "until 4:31 pm (14 mins from now)": the moment in the site's own time zone, and how far
	 * off it is. The second part reads the same wherever the reader is, and on a site whose
	 * time zone was never set (it then keeps world time, which is nobody's kitchen clock).
	 *
	 * @param int  $until Unix time the lock opens.
	 * @param bool $mail  For an email, which is read later: counted from when it was written.
	 * @return string '' when no moment is known.
	 */
	public static function until_words( $until, $mail = false ) {
		$until = (int) $until;
		if ( $until <= 0 ) {
			return '';
		}
		$off = human_time_diff( time(), max( time() + 1, $until ) );
		return $mail
			/* translators: 1: a time today, or a date and a time, 2: a length of time ("14 mins") */
			? sprintf( __( 'until %1$s (about %2$s after this message was written)', 'doctorx-hardening' ), self::when_words( $until ), $off )
			/* translators: 1: a time today, or a date and a time, 2: a length of time ("14 mins") */
			: sprintf( __( 'until %1$s (about %2$s from now)', 'doctorx-hardening' ), self::when_words( $until ), $off );
	}

	/**
	 * What to tell somebody who meets the lock.
	 *
	 * @param int $user_id User.
	 * @return string
	 */
	public static function lock_words( $user_id ) {
		return self::lock_sentence( self::lock_until( $user_id ) );
	}

	/**
	 * The same, for a moment that is known already.
	 *
	 * @param int $until Unix time the lock opens (0 = not known: both locks are described).
	 * @return string
	 */
	public static function lock_sentence( $until ) {
		$way_out = __( 'A new password opens the lock at once, whoever typed the wrong codes: use "Lost your password?". If the wrong codes were not yours, somebody knows your password, so do that now.', 'doctorx-hardening' );
		if ( (int) $until <= 0 ) {
			return __( 'Too many wrong sign-in codes, so the second step is locked: for up to fifteen minutes after five wrong codes, and for up to a day after twenty in 24 hours.', 'doctorx-hardening' ) . ' ' . $way_out;
		}
		/* translators: %s: "until 4:31 pm (14 mins from now)" */
		return sprintf( __( 'Too many wrong sign-in codes. The second step is locked %s.', 'doctorx-hardening' ), self::until_words( $until ) ) . ' ' . $way_out;
	}

	/**
	 * Take a code somebody typed. The try is written down first and looked at second, so that
	 * however many guesses arrive at the same moment, no more than five wrong ones are ever
	 * looked at in fifteen minutes, and no more than twenty in 24 hours. A right code starts
	 * the fifteen minutes afresh but not the day: only a new password wipes the day's count
	 * (otherwise each sign-in by the real person would hand a guesser twenty more tries).
	 *
	 * @param int    $user_id   User.
	 * @param string $typed     What they typed.
	 * @param bool   $backup_ok Whether a backup code will do.
	 * @param string $where     'signin' (the code page, after a right password), 'screen'
	 *                          (the person's own screen, signed in), or 'mail' (an emailed code asked
	 *                          of somebody without two-step sign-in): decides what a warning says.
	 * @return string 'app' or 'backup' (right), 'wrong', or 'locked' (not looked at).
	 */
	public static function try_code( $user_id, $typed, $backup_ok = true, $where = 'signin' ) {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( self::locked( $user_id ) ) {
			return 'locked';
		}
		if ( ! self::looks_like_code( $typed, $backup_ok ) || self::stale_app_code( $user_id, $typed ) ) {
			// A slip of the fingers; a backup code where only a code from the app is taken; or a code from
			// the app on a site whose keys changed, where no such code can be right (people type it from
			// habit). None of these is a guess: not counted, and nothing is used up.
			return 'wrong';
		}
		$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $user_id, 'meta_key' => self::META_FAILS, 'meta_value' => (string) time() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.SlowDBQuery
		$mine = (int) $wpdb->insert_id;
		$n    = $mine ? self::tries( $user_id ) : self::MAX_WRONG + 1;
		$day  = $mine ? self::tries( $user_id, DAY_IN_SECONDS ) : self::DAY_MAX + 1;
		if ( $n > self::MAX_WRONG || $day > self::DAY_MAX ) {
			// Too many at once, or the try could not be written down: this one is not looked at, and does not make the lock longer.
			if ( $mine ) {
				$wpdb->delete( $wpdb->usermeta, array( 'umeta_id' => $mine ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
			wp_cache_delete( $user_id, 'user_meta' );
			return 'locked';
		}
		$by = self::accept( $user_id, $typed, 0, $backup_ok );
		// Whatever this try turns out to be, wrong codes older than a day are no longer kept.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s AND CAST( meta_value AS UNSIGNED ) <= %d", $user_id, self::META_FAILS, time() - DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( '' !== $by ) {
			// Right: this try was no wrong code. The wrong ones before it no longer count toward "five in
			// fifteen minutes" (the person is in), but they stay on the day's count.
			$wpdb->delete( $wpdb->usermeta, array( 'umeta_id' => $mine ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_value = %d WHERE user_id = %d AND meta_key = %s AND CAST( meta_value AS UNSIGNED ) > %d", time() - self::WINDOW, $user_id, self::META_FAILS, time() - self::WINDOW ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			wp_cache_delete( $user_id, 'user_meta' );
			return $by;
		}
		// Wrong: the row stays as the record of it.
		wp_cache_delete( $user_id, 'user_meta' );
		$now_locked = $n >= self::MAX_WRONG || $day >= self::DAY_MAX;
		if ( 'signin' === $where && ! $now_locked && (int) get_user_meta( $user_id, self::META_TOLD, true ) < time() - DAY_IN_SECONDS ) {
			// The first wrong code after a right password: the earliest sign that somebody else may have
			// the password, said once a day at most. (Somebody who guesses slowly never reaches the lock.)
			// Marked before the mail goes, so that two wrong codes at the same moment make one mail.
			update_user_meta( $user_id, self::META_TOLD, time() );
			$sent = self::tell(
				$user_id,
				__( 'A wrong sign-in code on your account', 'doctorx-hardening' ),
				__( 'Somebody typed your password correctly and then a wrong sign-in code. If that was you, there is nothing to do. If it was not, your password is known to someone else: change it now (the "Lost your password?" link on the sign-in page works without a code). Nobody can get in without a code from your phone or one of your backup codes. You are told about this once a day at most.', 'doctorx-hardening' )
			);
			if ( ! $sent ) {
				delete_user_meta( $user_id, self::META_TOLD ); // The mail system did not take it: the next wrong code tries again.
			}
		}
		if ( $now_locked && 'mail' !== $where && (int) get_user_meta( $user_id, self::META_TOLD_L, true ) < time() - DAY_IN_SECONDS ) {
			// Locked. They are told (once a day at most, however long somebody keeps trying).
			update_user_meta( $user_id, self::META_TOLD_L, time() );
			// (Wrong codes arriving in the same instant can leave fewer on the count than made the lock:
			// then no moment is known, and none is invented.)
			$until = self::until_words( self::lock_until( $user_id ), true );
			$until = '' !== $until ? $until : __( 'for a short while', 'doctorx-hardening' );
			$sent  = self::tell(
				$user_id,
				__( 'Wrong sign-in codes on your account', 'doctorx-hardening' ),
				'screen' === $where
					/* translators: %s: "until 4:31 pm (14 mins after this message was written)", or "for a short while" */
					? sprintf( __( 'Several wrong codes were typed on your Two-step sign-in screen, by somebody who was signed in to your account, so the codes are locked %s. If that was you, wait and try again, or change your password, which opens the lock at once. If it was not, somebody is using your account: change your password now. The lock comes after five wrong codes in fifteen minutes, and after twenty in 24 hours.', 'doctorx-hardening' ), $until )
					/* translators: %s: "until 4:31 pm (14 mins after this message was written)", or "for a short while" */
					: sprintf( __( 'Somebody typed your password correctly and then got the sign-in code wrong several times, so the second step of your sign-in is locked %s. Nobody can get in without a code from your phone or one of your backup codes, and while it is locked you cannot sign in either. If that was you, wait and sign in again, or set a new password with the "Lost your password?" link on the sign-in page, which opens the lock at once. If it was not, your password is known to someone else: set a new one now with that link (it works without a code). The lock comes after five wrong codes in fifteen minutes, and after twenty in 24 hours.', 'doctorx-hardening' ), $until )
			);
			if ( ! $sent ) {
				delete_user_meta( $user_id, self::META_TOLD_L );
			}
		}
		return 'wrong';
	}

	/**
	 * A new password, set through the "Lost your password?" email: whoever guessed codes with
	 * the old one is out, so the count of wrong codes starts again and the real person is not
	 * kept waiting. (A sign-in that was waiting for a code ends too: see challenge().)
	 *
	 * @param WP_User $user Whose password.
	 */
	public static function new_password( $user ) {
		if ( $user instanceof WP_User ) {
			delete_user_meta( $user->ID, self::META_FAILS );
		}
	}

	/**
	 * A password set by anything that calls WordPress's wp_set_password(): a shop plugin's own
	 * "lost password" page, a command-line tool. WordPress also calls it at sign-in merely to
	 * store the same password in a newer form, which shuts nobody out: only a password that
	 * differs from the old one opens the lock. WordPress says what the account was like before
	 * since version 6.7; on older ones only the two hooks above open the lock.
	 *
	 * @param string       $password The new password.
	 * @param int          $user_id  Whose.
	 * @param WP_User|null $before   The account as it was.
	 */
	public static function password_set( $password, $user_id = 0, $before = null ) {
		if ( ! ( $before instanceof WP_User ) || '' === (string) $before->user_pass || (int) $before->ID !== (int) $user_id ) {
			return;
		}
		if ( ! get_user_meta( (int) $user_id, self::META_FAILS ) ) {
			return; // No wrong codes are written down for this account: there is no lock to open, and no password to compare (an import of thousands of accounts passes here).
		}
		// No account is named to the check: it only compares, and stores nothing.
		if ( wp_check_password( (string) $password, (string) $before->user_pass ) ) {
			return; // The same password, stored afresh.
		}
		delete_user_meta( (int) $user_id, self::META_FAILS );
	}

	/**
	 * The same when a password is changed on the profile screen.
	 *
	 * @param int     $user_id User.
	 * @param WP_User $before  The account as it was.
	 */
	public static function profile_updated( $user_id, $before ) {
		$now = get_userdata( (int) $user_id );
		if ( $now && $before instanceof WP_User && (string) $now->user_pass !== (string) $before->user_pass ) {
			delete_user_meta( (int) $user_id, self::META_FAILS );
		}
	}

	/**
	 * Email a person about their own account.
	 *
	 * @param int    $user_id User.
	 * @param string $subject Subject (the site's name is put in front).
	 * @param string $text    Text.
	 * @return bool Whether the site's mail system took the message.
	 */
	private static function tell( $user_id, $subject, $text ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return false;
		}
		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		return (bool) wp_mail( $user->user_email, '[' . $site . '] ' . $subject, $text . "\n\n" . home_url( '/' ) . "\n" );
	}

	/**
	 * The second step has stopped for everybody (the switch on the settings screen, or the
	 * plugin was deactivated): tell each person who had it on, and the site's administration
	 * address. From then on a password alone signs them in.
	 *
	 * This runs inside the request of whoever pressed the button, and that request has to end
	 * (a plugin that cannot be deactivated because its goodbye took too long would be worse):
	 * after twenty seconds of writing to people it stops, and the administration address is
	 * told how many were not written to.
	 *
	 * @param string $how A sentence saying what happened.
	 * @return array told and missed (how many people), names (of up to fifty of those not
	 *               reached), owner (bool: the message to the administration address was taken).
	 */
	public static function tell_stopped( $how ) {
		global $wpdb;
		$done = array( 'told' => 0, 'missed' => 0, 'names' => array(), 'owner' => false );
		if ( ! self::available() ) {
			return $done;
		}
		$text = __( 'Two-step sign-in has stopped on this site, so signing in to your account now takes only your password.', 'doctorx-hardening' ) . ' ' . (string) $how . ' ' . __( 'What you set up is kept for now: if it is switched back on, your app and your backup codes work as before (if the plugin is deleted, it is removed). If you did not expect this, ask the person who looks after the site. If that is you and you did not do this, somebody else may have an administrator\'s access: sign in, change your password, and look at Settings → Hardening and at the list of plugins.', 'doctorx-hardening' );
		/**
		 * How many seconds may be spent writing to people before the request moves on.
		 *
		 * @param int $seconds Twenty.
		 */
		$stop_at = microtime( true ) + max( 0, (int) apply_filters( 'doctorx_hardening_tell_seconds', 20 ) );
		$last    = 0;
		while ( true ) {
			$ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND user_id > %d ORDER BY user_id LIMIT 200", self::META_ON, $last ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			foreach ( $ids as $id ) {
				$id   = (int) $id;
				$last = $id;
				if ( ! self::is_on( $id ) ) {
					continue;
				}
				$user = get_userdata( $id );
				if ( $user && microtime( true ) < $stop_at && self::tell( $id, __( 'Two-step sign-in has stopped on this site', 'doctorx-hardening' ), $text ) ) {
					++$done['told'];
				} else {
					++$done['missed']; // Out of time, or the mail system did not take it.
					if ( count( $done['names'] ) < 50 ) {
						$done['names'][] = self::name_of( $id );
					}
				}
			}
			if ( count( $ids ) < 200 ) {
				break;
			}
		}
		// The site's administration address is told in any case, also when it is the address of one of
		// the people (the owner of a small shop): the count, and how to switch it back on, are in this message only.
		$admin  = (string) get_option( 'admin_email' );
		$missed = $done['missed'];
		if ( ( $done['told'] || $missed ) && is_email( $admin ) ) {
			$site  = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
			$all   = $done['told'] + $missed;
			$lines = array(
				__( 'Two-step sign-in has stopped on this site.', 'doctorx-hardening' ) . ' ' . (string) $how . ' ' . __( 'From now on a password alone signs these accounts in.', 'doctorx-hardening' ),
				$missed
					/* translators: 1: number of people who had two-step sign-in, 2: how many of them could not be told, 3: their names */
					? sprintf( __( 'People who had it on: %1$d. Could not be told by email: %2$d (the site\'s mail system did not take the message, or there were too many to write to in one go). Please tell them yourself: %3$s.', 'doctorx-hardening' ), $all, $missed, self::names_line( $done['names'], $missed ) )
					/* translators: %d: number of people */
					: sprintf( _n( '%d person had it on, and has been told by email.', '%d people had it on, and have been told by email.', $all, 'doctorx-hardening' ), $all ),
				__( 'To switch it back on: tick "Offer two-step sign-in" on Settings → Hardening, or activate the plugin again. What people set up is kept until the plugin is deleted.', 'doctorx-hardening' ),
				__( 'If nobody who looks after the site did this, somebody else has an administrator\'s access to it: change the administrators\' passwords and look through the list of users.', 'doctorx-hardening' ),
			);
			$done['owner'] = (bool) wp_mail( $admin, '[' . $site . '] ' . __( 'Two-step sign-in has stopped on this site', 'doctorx-hardening' ), implode( "\n\n", $lines ) . "\n\n" . home_url( '/' ) . "\n" );
		}
		return $done;
	}

	/* --------------------------------------------------------------------- sign-in */

	/** wp_signon() is about to check a password (nothing else fires this action). */
	public static function note_signon() {
		self::$signon   = true;
		self::$remember = null;
	}

	/** wp_signon() has finished, one way or the other. */
	public static function signon_over() {
		self::$signon   = false;
		self::$remember = null;
	}

	/**
	 * Filter secure_signon_cookie: wp_signon() shows what it was handed here, "remember me"
	 * included. A sign-in form of another plugin's making names its fields as it likes, so the
	 * box is read from what the form told WordPress, not from a field name.
	 *
	 * @param bool  $secure      Passed through untouched.
	 * @param array $credentials What wp_signon() was given.
	 * @return bool
	 */
	public static function note_remember( $secure, $credentials = array() ) {
		if ( self::$signon && is_array( $credentials ) && array_key_exists( 'remember', $credentials ) ) {
			self::$remember = ! empty( $credentials['remember'] );
		}
		return $secure;
	}

	/**
	 * Filter authenticate, first of all: a new check starts, so what an earlier check in the
	 * same request found out (XML-RPC can carry several) says nothing about this one.
	 *
	 * @param WP_User|WP_Error|null $user Passed through untouched.
	 * @return WP_User|WP_Error|null
	 */
	public static function before_password( $user ) {
		self::$app_password = 0;
		return $user;
	}

	/**
	 * WordPress accepted an application password in the check that is running.
	 *
	 * @param WP_User $user Whose.
	 */
	public static function note_app_password( $user ) {
		self::$app_password = $user instanceof WP_User ? (int) $user->ID : 0;
	}

	/**
	 * Filter authenticate, after WordPress has checked the password: for somebody with two-step
	 * sign-in, the password alone opens nothing.
	 *
	 * @param WP_User|WP_Error|null $user     What the earlier checks made of it.
	 * @param string                $username What was typed as the name.
	 * @param string                $password What was typed as the password.
	 * @return WP_User|WP_Error|null
	 */
	public static function after_password( $user, $username = '', $password = '' ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}
		$mail_only = false;
		if ( self::$mail_step_only || ! self::asked_of( $user->ID ) ) {
			/**
			 * Ask somebody who has no two-step sign-in for a code sent to their email address before this
			 * sign-in goes on. The sign-in extras say yes when the reCAPTCHA check found the sign-in doubtful.
			 *
			 * @param bool    $ask  False by default.
			 * @param WP_User $user Whose password was right.
			 */
			$mail_only = (bool) apply_filters( 'doctorx_hardening_sign_in_needs_mail_code', false, $user );
			if ( ! $mail_only ) {
				return $user;
			}
		}
		if ( (int) $user->ID === self::$app_password || '' === (string) $password ) {
			return $user; // This account's application password (its own key), or no password at all (a cookie being read).
		}
		$browser_form = self::$signon
			&& ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
			&& ! ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			&& ! wp_doing_ajax();
		if ( $mail_only && ! $browser_form ) {
			return $user; // The emailed code is asked only on a sign-in form in a browser.
		}
		/**
		 * Let somebody with two-step sign-in in without a code from this browser, because they asked
		 * the site to remember it (the sign-in extras keep that list).
		 *
		 * @param bool    $skip False by default.
		 * @param WP_User $user Whose password was right.
		 */
		if ( ! $mail_only && $browser_form && apply_filters( 'doctorx_hardening_two_step_remembered', false, $user ) ) {
			return $user;
		}
		if ( ! $browser_form ) {
			return new WP_Error(
				'drx_two_step_needed',
				sprintf(
					/* translators: %s: address of the sign-in page */
					__( 'This account uses two-step sign-in. Sign in at %s, or give an app its own application password (at the bottom of the account\'s profile).', 'doctorx-hardening' ),
					wp_login_url()
				)
			);
		}
		if ( self::locked( $user->ID ) ) {
			return new WP_Error( 'drx_two_step_locked', self::lock_words( $user->ID ) );
		}
		// The password was right. Ask for the code on a page of its own; nothing is signed in yet.
		// WordPress's own sign-in form, whose password was just found right: nobody is signed in yet and the form has no
		// nonce. Only where to go next and "Remember me" are read, each sanitized as read; wp_safe_redirect() checks the address again.
		// phpcs:disable WordPress.Security.NonceVerification
		$to      = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? wp_sanitize_redirect( wp_unslash( $_REQUEST['redirect_to'] ) ) : ''; // Checked again by wp_safe_redirect() when used.
		$interim = isset( $_REQUEST['interim-login'] );
		$token   = self::start_challenge( $user->ID, null !== self::$remember ? self::$remember : ! empty( $_POST['rememberme'] ), $to, $interim, $mail_only );
		// phpcs:enable
		self::$signon   = false;
		self::$remember = null;
		if ( $mail_only ) {
			// The code goes out at once; the page that asks for it can send another.
			DoctorX_Hardening_Mail_Code::$forced = true;
			DoctorX_Hardening_Mail_Code::send( $user->ID, $token, 'mail' );
			DoctorX_Hardening_Mail_Code::$forced = false;
		}
		// An address this plugin made itself, on the site's own sign-in page: followed also where the
		// sign-in page lives on another host than the front of the site.
		wp_redirect( self::challenge_url( $token, $interim ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		exit;
	}

	/**
	 * Remember that somebody got their password right and is now asked for a code.
	 *
	 * @param int    $user_id  User.
	 * @param bool   $remember Whether they ticked "Remember me".
	 * @param string $to       Where they were going.
	 * @param bool   $interim  Whether it is the small sign-in box WordPress shows over a screen whose session ran out.
	 * @param bool   $mail     Whether only a code sent by email is asked (somebody without two-step sign-in whose sign-in looked doubtful).
	 * @return string The value that names this sign-in in the address of the code page.
	 */
	public static function start_challenge( $user_id, $remember = false, $to = '', $interim = false, $mail = false ) {
		$token = wp_generate_password( 40, false, false );
		$user  = get_userdata( (int) $user_id );
		// Kept in the database with its own end time, not in a transient: a flush of the object cache
		// in the middle of signing in no longer loses it (0.7.1; idea from BuyRealty, logic only).
		DoctorX_Hardening_Hold::put(
			hash( 'sha256', $token ),
			array( 'user' => (int) $user_id, 'remember' => (bool) $remember, 'to' => (string) $to, 'interim' => (bool) $interim, 'made' => time(), 'pass' => $user ? self::pass_mark( $user ) : '', 'mail' => (bool) $mail ),
			self::ASK_FOR,
			(int) $user_id
		);
		return $token;
	}

	/**
	 * A mark of the password an account has now, which gives nothing of it away. A sign-in
	 * that is waiting for its code ends when the password is changed meanwhile.
	 *
	 * @param WP_User $user Account.
	 * @return string
	 */
	private static function pass_mark( WP_User $user ) {
		return hash_hmac( 'sha256', 'pass|' . (int) $user->ID . '|' . (string) $user->user_pass, self::key() );
	}

	/**
	 * The sign-in a value names, while it is good (ten minutes).
	 *
	 * @param string $token Value.
	 * @return array|null
	 */
	public static function challenge( $token ) {
		$token = (string) $token;
		if ( ! preg_match( '/^[A-Za-z0-9]{40}$/', $token ) ) {
			return null;
		}
		$ch = DoctorX_Hardening_Hold::get( hash( 'sha256', $token ) );
		if ( ! is_array( $ch ) || empty( $ch['user'] ) || ! isset( $ch['made'] ) || (int) $ch['made'] <= time() - self::ASK_FOR ) {
			return null;
		}
		$user = get_userdata( (int) $ch['user'] );
		// The password that opened this sign-in must still be the account's password.
		return $user && isset( $ch['pass'] ) && hash_equals( (string) $ch['pass'], self::pass_mark( $user ) ) ? $ch : null;
	}

	/**
	 * The address of the page that asks for the code.
	 *
	 * @param string $token   Value.
	 * @param bool   $interim See start_challenge().
	 * @return string
	 */
	public static function challenge_url( $token, $interim = false ) {
		$args = array( 'action' => 'drxh2fa', 'c' => rawurlencode( (string) $token ) );
		if ( $interim ) {
			$args['interim-login'] = '1';
		}
		return add_query_arg( $args, wp_login_url() );
	}

	/**
	 * Somebody answers the code page.
	 *
	 * @param string $token Value in the address.
	 * @param string $typed What they typed.
	 * @return array result ('ok', 'wrong', 'locked' or 'gone'); for 'ok': user (WP_User), challenge (array), by ('app' or 'backup'); for 'locked': until (unix time the lock opens).
	 */
	public static function answer( $token, $typed ) {
		$ch   = self::challenge( $token );
		$user = $ch ? get_userdata( (int) $ch['user'] ) : false;
		$key  = hash( 'sha256', (string) $token );
		$mail = $ch && ! empty( $ch['mail'] );
		if ( ! $ch || ! $user || ! ( $mail || ( ! self::$mail_step_only && self::asked_of( $user->ID ) ) ) ) {
			return array( 'result' => 'gone' );
		}
		$forced                              = DoctorX_Hardening_Mail_Code::$forced;
		DoctorX_Hardening_Mail_Code::$signin = true; // An emailed code counts here only (when that is switched on).
		DoctorX_Hardening_Mail_Code::$forced = $mail; // Asked of somebody without two-step sign-in: only the emailed code.
		try {
			$by = $mail ? self::try_code( $user->ID, $typed, false, 'mail' ) : self::try_code( $user->ID, $typed );
		} finally {
			DoctorX_Hardening_Mail_Code::$signin = false;
			DoctorX_Hardening_Mail_Code::$forced = $forced;
		}
		if ( 'app' === $by || 'backup' === $by || 'mail' === $by ) {
			if ( ! DoctorX_Hardening_Hold::drop( $key ) ) {
				return array( 'result' => 'gone' ); // One use: another request at the same moment took this sign-in.
			}
			if ( 'backup' === $by ) {
				$left = self::codes_left( $user->ID );
				self::tell(
					$user->ID,
					__( 'A backup code was used to sign in', 'doctorx-hardening' ),
					/* translators: %d: number of backup codes left */
					sprintf( _n( 'One of your backup codes was just used to sign in to your account. You have %d code left. If that was not you, change your password now and make new backup codes.', 'One of your backup codes was just used to sign in to your account. You have %d codes left. If that was not you, change your password now and make new backup codes.', $left, 'doctorx-hardening' ), $left )
				);
			}
			return array( 'result' => 'ok', 'user' => $user, 'challenge' => $ch, 'by' => $by );
		}
		if ( 'wrong' === $by && ( $mail || self::looks_like_code( $typed ) ) && ! self::stale_app_code( $user->ID, $typed ) ) {
			/** This action is documented in wp-includes/pluggable.php (tools that watch failed sign-ins see wrong codes too). */
			do_action( 'wp_login_failed', $user->user_login, new WP_Error( 'drx_two_step_wrong', __( 'A wrong sign-in code was typed after the right password.', 'doctorx-hardening' ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
		}
		if ( 'locked' === $by || self::locked( $user->ID ) ) {
			DoctorX_Hardening_Hold::drop( $key );
			return array( 'result' => 'locked', 'until' => self::lock_until( $user->ID ) );
		}
		return array( 'result' => 'wrong' );
	}

	/**
	 * Where somebody goes after signing in (the same rules WordPress's own sign-in page follows).
	 *
	 * @param WP_User $user User.
	 * @param string  $want Where they were going ('' = the dashboard).
	 * @return string
	 */
	public static function landing( WP_User $user, $want ) {
		$want = (string) $want;
		$to   = '' !== $want ? $want : admin_url();
		/** This filter is documented in wp-login.php */
		$to = (string) apply_filters( 'login_redirect', $to, $want, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
		// As WordPress's own sign-in page: every six months an administrator is first asked whether the
		// site's administration email address is still right (it is where the security.txt reminder goes).
		if ( $user->has_cap( 'manage_options' ) ) {
			/** This filter is documented in wp-login.php */
			$every = (int) apply_filters( 'admin_email_check_interval', 6 * MONTH_IN_SECONDS ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
			if ( $every > 0 && time() > (int) get_option( 'admin_email_lifespan' ) ) {
				return add_query_arg( array( 'action' => 'confirm_admin_email', 'wp_lang' => get_user_locale( $user ) ), wp_login_url( wp_validate_redirect( $to, admin_url() ) ) );
			}
		}
		if ( '' === $to || 'wp-admin/' === $to || admin_url() === $to ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$to = user_admin_url();
			} elseif ( is_multisite() && ! $user->has_cap( 'read' ) ) {
				$to = get_dashboard_url( $user->ID );
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			}
		}
		return wp_validate_redirect( $to, admin_url() );
	}

	/**
	 * The page that asks for the code (wp-login.php?action=drxh2fa). Reached only after the
	 * right password; signs nobody in until the code is right.
	 */
	public static function challenge_page() {
		// The code page of a sign-in: nobody is signed in yet, so there is no nonce. The secret value in its address (made
		// for one sign-in whose password was right, good for ten minutes and once) is the check. Each value is sanitized as read.
		// phpcs:disable WordPress.Security.NonceVerification
		$token = isset( $_REQUEST['c'] ) && is_string( $_REQUEST['c'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['c'] ) ) : '';
		$ch    = self::challenge( $token );
		// Back to the sign-in page with the reason; in the small sign-in box, it stays the small box.
		$away  = static function ( $why, $until = 0 ) {
			$args = array( 'drxh2fa' => $why );
			if ( $until > 0 ) {
				$args['drx_until'] = (int) $until; // When the lock opens, for the sentence on the sign-in page.
			}
			if ( isset( $_REQUEST['interim-login'] ) ) {
				$args['interim-login'] = '1';
			}
			wp_redirect( add_query_arg( $args, wp_login_url() ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the site's own sign-in page.
			exit;
		};
		if ( ! $ch ) {
			$away( 'gone' );
		}
		DoctorX_Hardening_Mail_Code::$forced = ! empty( $ch['mail'] ); // Somebody without two-step sign-in, asked for an emailed code.
		$error  = '';
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( 'POST' === $method && empty( $_COOKIE[ TEST_COOKIE ] ) ) {
			// WordPress's sign-in page sets a test cookie on every visit. Without it, the sign-in cookie
			// would not be kept either: say so, and do not count or use up the code.
			$error = __( 'Your browser is blocking cookies, so signing in cannot work. Allow cookies for this site and try again.', 'doctorx-hardening' );
		} elseif ( 'POST' === $method && isset( $_POST['drx_send_code'] ) ) {
			// "Email me a code instead" (only where that is switched on): nothing is counted, nothing is used up.
			$sent  = DoctorX_Hardening_Mail_Code::send( (int) $ch['user'], $token, 'text' === sanitize_key( wp_unslash( $_POST['drx_send_code'] ) ) ? 'text' : 'mail' );
			$error = $sent['ok'] ? '' : $sent['said'];
			if ( $sent['ok'] ) {
				DoctorX_Hardening_Mail_Code::$said = $sent['said'];
			}
		} elseif ( 'POST' === $method ) {
			$typed = isset( $_POST['drx_code'] ) && is_string( $_POST['drx_code'] ) ? sanitize_text_field( wp_unslash( $_POST['drx_code'] ) ) : '';
			$res   = self::answer( $token, $typed );
			if ( 'ok' === $res['result'] ) {
				self::$passed_by = (string) $res['by'];
				if ( empty( $res['challenge']['mail'] ) && ! empty( $_POST['drxh_device'] ) ) {
					/**
					 * The second step was passed and "Remember this device" was ticked (the sign-in extras keep the list).
					 *
					 * @param WP_User $user Who signed in.
					 */
					do_action( 'doctorx_hardening_two_step_remember_device', $res['user'] );
				}
				self::finish( $res['user'], $res['challenge'] );
			}
			if ( 'wrong' !== $res['result'] ) {
				$away( $res['result'], isset( $res['until'] ) ? (int) $res['until'] : 0 );
			}
			$error = ! empty( $ch['mail'] )
				? __( 'That code is not right. Type the code of eight digits from the email we sent, or ask for a new one.', 'doctorx-hardening' )
				: ( self::readable( (int) $ch['user'] )
				? __( 'That code is not right. The app shows a new code every 30 seconds, and each code works once: if you have just used this one, wait for the next. If it keeps failing, check that your phone sets its clock automatically. If nobody\'s codes work, the clock of the website\'s server may be wrong (your web host can check).', 'doctorx-hardening' )
				: ( self::stale_app_code( (int) $ch['user'], $typed )
					? __( 'A code from the app cannot be checked on this site until you have set two-step sign-in up again (it was not counted as a wrong code). Type one of the backup codes you saved when you switched it on.', 'doctorx-hardening' )
					: __( 'That is not one of your backup codes. Each backup code works once: type another of the codes you saved when you switched two-step sign-in on.', 'doctorx-hardening' ) ) );
		}
		// phpcs:enable
		self::render_challenge( $token, $ch, $error );
		exit;
	}

	/**
	 * The code was right: sign them in, and send them on.
	 *
	 * @param WP_User $user User.
	 * @param array   $ch   The sign-in that was waiting.
	 */
	private static function finish( WP_User $user, array $ch ) {
		$remember = ! empty( $ch['remember'] );
		/** This filter is documented in wp-includes/user.php */
		$secure = apply_filters( 'secure_signon_cookie', is_ssl(), array( 'user_login' => $user->user_login, 'user_password' => '', 'remember' => $remember ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
		wp_set_auth_cookie( $user->ID, $remember, $secure );
		// As WordPress does after a right password: a "lost password" link that was waiting is no longer good.
		if ( ! empty( $user->user_activation_key ) ) {
			global $wpdb;
			$wpdb->update( $wpdb->users, array( 'user_activation_key' => '' ), array( 'ID' => $user->ID ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			clean_user_cache( $user );
		}
		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
		if ( ! empty( $ch['interim'] ) ) {
			// The small sign-in box over a screen whose session ran out: WordPress's own page marks itself
			// as done through this variable, and the screen underneath closes the box when it sees that.
			$GLOBALS['interim_login'] = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- the variable wp-login.php itself sets at this point.
			login_header( '', '<p class="message">' . esc_html__( 'You have signed in. This box closes by itself.', 'doctorx-hardening' ) . '</p>' );
			echo '</div>';
			/** This action is documented in wp-login.php */
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress's own hook.
			echo '</body></html>';
			exit;
		}
		wp_safe_redirect( self::landing( $user, isset( $ch['to'] ) ? (string) $ch['to'] : '' ) ); // Where the visitor asked to go: checked against the site's own addresses.
		exit;
	}

	/** Filter login_display_language_dropdown: the language menu under the sign-in form would lose the code page's address. */
	public static function no_language_menu( $show ) {
		// The sign-in page's action as wp-login.php itself read it (its global $action), not the request.
		return isset( $GLOBALS['action'] ) && 'drxh2fa' === $GLOBALS['action'] ? false : $show;
	}

	/**
	 * Draw the code page with WordPress's own sign-in page around it.
	 *
	 * @param string $token Value in the address.
	 * @param array  $ch    The sign-in that is waiting.
	 * @param string $error What to say when the last code was wrong.
	 */
	private static function render_challenge( $token, array $ch, $error ) {
		$errors = new WP_Error();
		if ( '' !== $error ) {
			$errors->add( 'drx_two_step_wrong', $error );
		}
		if ( '' !== DoctorX_Hardening_Mail_Code::$said ) {
			$errors->add( 'drx_mail_code_sent', DoctorX_Hardening_Mail_Code::$said, 'message' );
		}
		if ( ! empty( $ch['interim'] ) ) {
			// The small sign-in box: WordPress's own page sets this a few lines after it calls us, so the box would otherwise be drawn as a full page.
			$GLOBALS['interim_login'] = true; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- the variable wp-login.php itself sets.
		}
		$app_ok = self::readable( (int) $ch['user'] );
		$mail   = ! empty( $ch['mail'] );
		if ( $mail && '' === DoctorX_Hardening_Mail_Code::$said && '' === $error ) {
			$errors->add(
				'drx_mail_code_asked',
				DoctorX_Hardening_Mail_Code::sent_for( (int) $ch['user'], $token )
					? __( 'To finish signing in, type the code of eight digits we have just sent to your email address. This step is asked when the site cannot be sure a sign-in comes from a person.', 'doctorx-hardening' )
					: __( 'To finish signing in, ask for a code by email with the button below. This step is asked when the site cannot be sure a sign-in comes from a person.', 'doctorx-hardening' ),
				'message'
			);
		}
		// One press of the button sends the code once (assets/two-step-login.js, printed by login_footer()).
		wp_enqueue_script( 'drxh-two-step-login', plugins_url( 'assets/two-step-login.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), DOCTORX_HARDENING_VERSION, true );
		login_header( __( 'Two-step sign-in', 'doctorx-hardening' ), '', $errors );
		?>
		<form name="drxh2fa" id="loginform" action="<?php echo esc_url( self::challenge_url( $token, ! empty( $ch['interim'] ) ) ); ?>" method="post" autocomplete="off">
			<?php if ( $mail ) : ?>
			<p><label for="drx_code"><?php esc_html_e( 'The code of eight digits from the email', 'doctorx-hardening' ); ?></label>
				<input type="text" name="drx_code" id="drx_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required></p>
			<?php elseif ( $app_ok ) : ?>
			<p><label for="drx_code"><?php esc_html_e( 'The six-digit code from your authenticator app', 'doctorx-hardening' ); ?></label>
				<input type="text" name="drx_code" id="drx_code" class="input" value="" size="20" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" required></p>
			<p class="description" style="margin-bottom:16px"><?php esc_html_e( 'No phone at hand? Type one of your backup codes instead.', 'doctorx-hardening' ); ?></p>
			<?php else : ?>
			<p id="drx-keys-changed" style="margin-bottom:16px"><?php esc_html_e( 'This site\'s security keys were changed, so codes from your authenticator app can no longer be checked here. Sign in with one of your backup codes, then set two-step sign-in up again. No backup codes? Another administrator of the site can switch it off for your account. If you are the only administrator, your web host can help: the file readme.txt of the DoctorX Hardening plugin says how, under "I lost my phone and my backup codes" (it lies in the plugin\'s folder on the server, usually wp-content/plugins/doctorx-hardening).', 'doctorx-hardening' ); ?></p>
			<p><label for="drx_code"><?php esc_html_e( 'One of your backup codes', 'doctorx-hardening' ); ?></label>
				<input type="text" name="drx_code" id="drx_code" class="input" value="" size="20" autocomplete="off" autocapitalize="characters" spellcheck="false" required></p>
			<?php endif; ?>
			<?php
			if ( ! $mail ) {
				/**
				 * Print more fields in the form that asks for the second step (the sign-in extras put
				 * "Remember this device" here).
				 *
				 * @param array $ch The sign-in that is waiting.
				 */
				do_action( 'doctorx_hardening_two_step_form', $ch );
			}
			?>
			<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Sign in', 'doctorx-hardening' ); ?>"></p>
		</form>
		<?php DoctorX_Hardening_Mail_Code::buttons( self::challenge_url( $token, ! empty( $ch['interim'] ) ), (int) $ch['user'] ); ?>
		<?php if ( empty( $ch['interim'] ) ) : ?>
			<p id="nav"><a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( '← Start again', 'doctorx-hardening' ); ?></a></p>
		<?php endif; ?>
		<?php
		login_footer( 'drx_code' );
	}

	/**
	 * Filter wp_login_errors: say on the sign-in page why somebody is back on it.
	 *
	 * @param WP_Error $errors Messages for the sign-in page.
	 * @return WP_Error
	 */
	public static function login_notes( $errors ) {
		// A note on the public sign-in page after this plugin sent somebody back to it (nobody is signed in, no form, so no
		// nonce): only one of two fixed notes can be chosen, the value is sanitized as read, and nothing is changed.
		$why = isset( $_GET['drxh2fa'] ) ? sanitize_key( wp_unslash( $_GET['drxh2fa'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! ( $errors instanceof WP_Error ) || '' === $why ) {
			return $errors;
		}
		if ( 'locked' === $why ) {
			// Nobody is named on this page. The moment the lock opens came along in the address; it is
			// believed only while it can be true (not past, not more than a day away), and without it
			// both locks are described.
			// Same note: a whole number, believed only while it can be true (below), and only ever shown as a time.
			$until = isset( $_GET['drx_until'] ) ? absint( wp_unslash( $_GET['drx_until'] ) ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			if ( $until > 0 && $until <= time() ) {
				// The page was left open, loaded again, or found again in the browser's history after the moment:
				// saying "is locked" now would send somebody away who can get in. A moment more than a day old is not named.
				$errors->add(
					'drx_two_step_was_locked',
					$until > time() - DAY_IN_SECONDS
						/* translators: %s: a time today, or a date and a time */
						? sprintf( __( 'Too many wrong sign-in codes had locked the second step. That lock was due to open (%s), and that time has passed: sign in again.', 'doctorx-hardening' ), self::when_words( $until ) )
						: __( 'Too many wrong sign-in codes had locked the second step. The time that lock was due to open has passed: sign in again.', 'doctorx-hardening' ),
					'message'
				);
			} else {
				$errors->add( 'drx_two_step_locked', self::lock_sentence( $until > time() && $until <= time() + DAY_IN_SECONDS + MINUTE_IN_SECONDS ? $until : 0 ) );
			}
		} elseif ( 'gone' === $why ) {
			$errors->add( 'drx_two_step_gone', __( 'The page that asked for your code is no longer good (it works for ten minutes, and once). Please sign in again.', 'doctorx-hardening' ), 'message' );
		}
		return $errors;
	}

	/* ------------------------------------------------------------- the person's page */

	public static function url( $args = array() ) {
		return add_query_arg( $args, admin_url( ( current_user_can( 'list_users' ) ? 'users.php' : 'profile.php' ) . '?page=' . self::SLUG ) );
	}

	public static function menu() {
		$hook = add_users_page( __( 'Two-step sign-in', 'doctorx-hardening' ), __( 'Two-step sign-in', 'doctorx-hardening' ), 'read', self::SLUG, array( __CLASS__, 'render' ) );
		if ( $hook ) {
			add_action( 'load-' . $hook, array( __CLASS__, 'page_post' ) );
		}
	}

	/**
	 * The page's own buttons post to the page itself (its address names it, so a sign-in rule elsewhere that sends
	 * people to this page lets its buttons through too). Each handler checks its own nonce first.
	 */
	public static function page_post() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$do     = isset( $_POST['drxh_do'] ) ? sanitize_key( wp_unslash( $_POST['drxh_do'] ) ) : '';
		if ( 'POST' !== $method || ! in_array( $do, array( 'start', 'cancel', 'confirm', 'codes', 'off' ), true ) ) {
			return;
		}
		// The nonce of that very button, before anything else (the handler checks it again with the capability).
		check_admin_referer( 'drxh_2fa_' . $do );
		call_user_func( array( __CLASS__, 'do_' . $do ) );
	}

	/** The QR code is drawn in the browser, by a script that ships with the plugin. */
	public static function assets( $hook ) {
		if ( false === strpos( (string) $hook, self::SLUG ) ) {
			return;
		}
		wp_enqueue_script( 'drxh-qrcode', plugins_url( 'assets/vendor/qrcode-generator.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), '1.4.4', true );
		wp_enqueue_script( 'drxh-two-step', plugins_url( 'assets/two-step.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array( 'drxh-qrcode' ), DOCTORX_HARDENING_VERSION, true );
	}

	/**
	 * Check that the request comes from the signed-in person's own screen, or stop.
	 *
	 * @param string $do Which button.
	 * @return int Their user id.
	 */
	private static function guard( $do ) {
		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'Sign in first.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_2fa_' . $do );
		if ( ! current_user_can( 'read' ) ) { // The page's own capability: each person acts on their own account only.
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		return (int) get_current_user_id();
	}

	/**
	 * The code typed in a button's form, read only with that button's own nonce (guard() checked it, and it is checked
	 * here again so the field is never read from any other request).
	 *
	 * @param string $do Which button.
	 * @return string
	 */
	private static function typed_code( $do ) {
		if ( ! isset( $_POST['drx_code'], $_REQUEST['_wpnonce'] ) || ! is_string( $_POST['drx_code'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_2fa_' . $do ) ) {
			return '';
		}
		return sanitize_text_field( wp_unslash( $_POST['drx_code'] ) );
	}

	/**
	 * Go back to the page with a message.
	 *
	 * @param string $msg Message code.
	 */
	private static function back( $msg ) {
		if ( '' !== self::$back_to ) {
			// The website panel: the note waits on the account (an address with a note in it would be read without a nonce).
			if ( '' !== $msg ) {
				DoctorX_Hardening_Hold::put_for( (int) get_current_user_id(), 'front_msg', $msg, 5 * MINUTE_IN_SECONDS );
			}
			wp_safe_redirect( self::$back_to );
			exit;
		}
		wp_redirect( self::url( array( 'drx_msg' => $msg ) ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- this plugin's own screen.
		exit;
	}

	/** "Set up two-step sign-in": make a secret to scan. Nothing is switched on yet. */
	public static function do_start() {
		$uid = self::guard( 'start' );
		// Also for somebody whose old secret can no longer be read (the site's security keys changed): they set up again.
		if ( ! self::is_on( $uid ) || ! self::readable( $uid ) ) {
			self::mark_key();
			update_user_meta( $uid, self::META_PENDING, self::seal( DoctorX_Hardening_TOTP::new_secret() ) );
		}
		self::back( '' );
	}

	/** "Cancel": forget the secret that was being set up. */
	public static function do_cancel() {
		$uid = self::guard( 'cancel' );
		delete_user_meta( $uid, self::META_PENDING );
		self::back( '' );
	}

	/** "Switch on": the code they type proves the app has the secret. */
	public static function do_confirm() {
		$uid    = self::guard( 'confirm' );
		$secret = self::unseal( (string) get_user_meta( $uid, self::META_PENDING, true ) );
		$code   = self::typed_code( 'confirm' ); // Typed as "123 456" or "123-456" too: the check itself reads those.
		if ( '' === $secret || ( self::is_on( $uid ) && self::readable( $uid ) ) ) {
			self::back( '' );
		}
		$step = DoctorX_Hardening_TOTP::check( $secret, $code, time() );
		if ( $step <= 0 ) {
			self::back( 'wrong' );
		}
		$codes = self::switch_on( $uid, $secret );
		update_user_meta( $uid, self::META_LAST, $step ); // The code that switched it on does not also sign anybody in.
		DoctorX_Hardening_Hold::put_for( $uid, 'show', self::seal( implode( ' ', $codes ) ), 10 * MINUTE_IN_SECONDS ); // Sealed; user meta, never autoloaded.
		$why  = self::stopped_why();
		$then = __( 'Any other browser or device that was signed in to your account has been signed out. Application passwords you made earlier for apps still work without a code: look through them at the bottom of your profile and remove any you do not know. Keep your backup codes somewhere safe, away from your phone.', 'doctorx-hardening' );
		self::tell(
			$uid,
			__( 'Two-step sign-in is on', 'doctorx-hardening' ),
			( '' === $why
				? __( 'Two-step sign-in was just switched on for your account. From now on, signing in takes your password and a code from your authenticator app.', 'doctorx-hardening' )
				/* translators: %s: a sentence saying why nobody is asked for a code on this site right now */
				: sprintf( __( 'Two-step sign-in was just set up for your account. Right now nobody is asked for a code on this site, so signing in still takes only your password. %s Once that is changed, signing in takes your password and a code from your authenticator app.', 'doctorx-hardening' ), self::stopped_words( $why ) ) ) . ' ' . $then
		);
		self::back( 'on' );
	}

	/** "Make new backup codes": needs a code from the app. The old ones stop working. */
	public static function do_codes() {
		$uid = self::guard( 'codes' );
		if ( ! self::is_on( $uid ) ) {
			self::back( '' );
		}
		// A code from the app only: a backup code typed here by mistake is not used up.
		$by = self::try_code( $uid, self::typed_code( 'codes' ), false, 'screen' );
		if ( 'app' !== $by ) {
			self::back( 'locked' === $by ? 'locked' : 'wrong' );
		}
		DoctorX_Hardening_Hold::put_for( $uid, 'show', self::seal( implode( ' ', self::new_codes( $uid ) ) ), 10 * MINUTE_IN_SECONDS );
		/** This action is documented in switch_on(). */
		do_action( 'doctorx_hardening_two_step_switched', $uid, 'codes' );
		self::back( 'codes' );
	}

	/**
	 * "Switch off": needs a code from the app or a backup code. Not while the line in
	 * wp-config.php is there: whoever could add that line has the site's files, and it is the
	 * way out for a sole administrator who lost their phone and their codes.
	 */
	public static function do_off() {
		$uid = self::guard( 'off' );
		if ( ! self::is_on( $uid ) ) {
			self::back( '' );
		}
		if ( ! self::bypassed() ) {
			$by = self::try_code( $uid, self::typed_code( 'off' ), true, 'screen' );
			if ( 'app' !== $by && 'backup' !== $by ) {
				self::back( 'locked' === $by ? 'locked' : 'wrong' );
			}
		}
		self::switch_off( $uid );
		self::tell( $uid, __( 'Two-step sign-in is off', 'doctorx-hardening' ), __( 'Two-step sign-in was just switched off for your account, from your own Two-step sign-in screen. Signing in now takes only your password. If that was not you, change your password now and switch it back on.', 'doctorx-hardening' ) );
		self::back( 'off' );
	}

	/** An administrator switches it off for somebody who is locked out. */
	public static function do_reset() {
		$me     = is_user_logged_in() ? (int) get_current_user_id() : 0;
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		// Only what the button's own form posted counts: an address alone (a link, a picture) names nobody.
		$target = isset( $_POST['user'] ) ? absint( wp_unslash( $_POST['user'] ) ) : 0; // Used only after the nonce a few lines down, which has the account in its name.
		// And only a posted request does anything, whatever fields other code on the server may have put where.
		if ( ! $me || 'POST' !== $method ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		// The check is for this one account, and sits in the button's own form under a name of its own.
		check_admin_referer( 'drxh_2fa_reset_' . $target, 'drx_nonce' );
		if ( ! $target || $target === $me || ! current_user_can( 'edit_user', $target ) || ! current_user_can( 'edit_users' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		if ( self::is_on( $target ) ) {
			self::switch_off( $target );
			$who  = wp_get_current_user();
			$sent = self::tell(
				$target,
				__( 'Two-step sign-in is off', 'doctorx-hardening' ),
				/* translators: %s: name of the administrator */
				sprintf( __( 'Two-step sign-in was switched off for your account by %s, an administrator of the site. Signing in now takes only your password. You can switch it on again under Users (or Profile) → Two-step sign-in. If you did not ask for this, tell the site\'s owner.', 'doctorx-hardening' ), $who->display_name )
			);
			DoctorX_Hardening_Hold::put_for( $me, 'reset', array( 'user' => $target, 'told' => $sent ? 1 : 0 ), 5 * MINUTE_IN_SECONDS );
		}
		wp_redirect( add_query_arg( array( 'user_id' => $target ), admin_url( 'user-edit.php' ) ) . '#drx-two-step' ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- WordPress's own screen.
		exit;
	}

	/**
	 * On the profile screens: whether two-step sign-in is on for this account, and the way to
	 * the screen (their own) or the switch (an administrator, for somebody else).
	 *
	 * @param WP_User $user The account on the screen.
	 */
	public static function profile_note( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$own = (int) $user->ID === (int) get_current_user_id();
		$on  = self::is_on( $user->ID );
		$why = self::stopped_why();
		// The person's own screen and the administrator's button exist while the second step is offered
		// (also while the line in wp-config.php holds it off: that is when the way out is needed).
		$offered = '' === $why || 'line' === $why;
		if ( ! $on && ! $offered ) {
			return; // Not offered here, and nothing was set up for this account: there is nothing to say.
		}
		echo '<h2 id="drx-two-step">' . esc_html__( 'Two-step sign-in', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Status', 'doctorx-hardening' ) . '</th><td>';
		$since = wp_date( get_option( 'date_format' ), (int) get_user_meta( $user->ID, self::META_ON, true ) );
		if ( $on && '' === $why && ! self::readable( $user->ID ) ) {
			/* translators: %s: date */
			echo '<span id="drx-two-step-keys-changed">' . esc_html( sprintf( __( 'On since %s, but this site\'s security keys were changed since then, so codes from the app can no longer be checked: signing in takes the password and one of the backup codes, until it is set up again.', 'doctorx-hardening' ), $since ) ) . '</span>';
		} elseif ( $on && '' === $why ) {
			/* translators: %s: date */
			echo esc_html( sprintf( __( 'On since %s: signing in takes the password and a code from an authenticator app.', 'doctorx-hardening' ), $since ) );
		} elseif ( $on ) {
			// Set up, but nobody is asked for a code on this site right now: say so, and why.
			/* translators: %s: date */
			echo '<span id="drx-two-step-not-asked">' . esc_html( sprintf( __( 'Set up on %s, but nobody is asked for a code on this site right now, so signing in takes only the password.', 'doctorx-hardening' ), $since ) . ' ' . self::stopped_words( $why ) ) . '</span>';
		} else {
			esc_html_e( 'Off: signing in takes only the password.', 'doctorx-hardening' );
		}
		if ( $own && $offered ) {
			echo ' <a href="' . esc_url( self::url() ) . '">' . esc_html( $on ? __( 'Backup codes and switching off', 'doctorx-hardening' ) : __( 'Set it up', 'doctorx-hardening' ) ) . '</a>';
		} elseif ( ! $own && $on && $offered && current_user_can( 'edit_users' ) && current_user_can( 'edit_user', $user->ID ) ) {
			// This sits inside WordPress's own profile form, whose fields would go along and whose
			// "action" would win. So the button belongs to a small form of its own, printed at the
			// foot of the screen (reset_form()): pressing it posts that form and nothing else, and
			// the Enter key in a field of the profile still saves the profile.
			self::$reset_for[] = (int) $user->ID;
			echo '<br><button type="submit" class="button" id="drx-two-step-reset" form="drx-two-step-reset-form-' . (int) $user->ID . '"' . DoctorX_Hardening_Admin::ask_first( __( 'Switch two-step sign-in off for this account? Do this only when they have lost their phone and their backup codes, and you are sure it is them asking. An email about it goes to their address.', 'doctorx-hardening' ), __( 'Switch it off for this account', 'doctorx-hardening' ), 'click' ) . '>' . esc_html__( 'Switch it off for this account', 'doctorx-hardening' ) . '</button>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- ask_first() returns attributes it escaped itself.
		}
		$was_reset = $own ? null : DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'reset' );
		if ( is_array( $was_reset ) && isset( $was_reset['user'] ) && (int) $was_reset['user'] === (int) $user->ID ) {
			DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'reset' );
			echo '<p id="drx-two-step-reset-done"><strong>' . esc_html( ! empty( $was_reset['told'] )
				? __( 'Two-step sign-in is now off for this account. They have been told by email.', 'doctorx-hardening' )
				: __( 'Two-step sign-in is now off for this account. The site\'s mail system did not take the email to them: please tell them yourself.', 'doctorx-hardening' ) ) . '</strong></p>';
		}
		echo '</td></tr></table>';
	}

	/**
	 * At the foot of a profile screen that shows the administrator's button: the form the button
	 * posts. It holds nothing but which account, and the check made for that account. (One form
	 * for each account, named after it, should a screen ever show more than one profile.)
	 */
	public static function reset_form() {
		foreach ( array_unique( self::$reset_for ) as $id ) {
			echo '<form id="drx-two-step-reset-form-' . (int) $id . '" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:none">';
			echo '<input type="hidden" name="action" value="drxh_2fa_reset">';
			echo '<input type="hidden" name="user" value="' . esc_attr( (string) (int) $id ) . '">';
			echo '<input type="hidden" name="drx_nonce" value="' . esc_attr( wp_create_nonce( 'drxh_2fa_reset_' . (int) $id ) ) . '">';
			echo '</form>';
		}
		self::$reset_for = array();
	}

	/**
	 * A small form with one button, posted to this class.
	 *
	 * @param string $do    Which handler.
	 * @param string $label Button text.
	 * @param bool   $code  Whether it asks for a code.
	 * @param string $class Button class.
	 * @param string $ask   What the code field is called ('' = by what the button does).
	 */
	private static function form( $do, $label, $code = false, $class = 'button', $ask = '' ) {
		echo '<form method="post" action="' . esc_url( self::url() ) . '" class="drx-two-step-form" autocomplete="off">';
		echo '<input type="hidden" name="drxh_do" value="' . esc_attr( $do ) . '">';
		wp_nonce_field( 'drxh_2fa_' . $do );
		if ( $code ) {
			$id = 'drx-code-' . $do;
			echo '<label for="' . esc_attr( $id ) . '">' . esc_html( '' !== $ask ? $ask : ( 'off' === $do ? __( 'A code from your app, or a backup code', 'doctorx-hardening' ) : __( 'The six-digit code your app shows now', 'doctorx-hardening' ) ) ) . '</label> ';
			echo '<input type="text" name="drx_code" id="' . esc_attr( $id ) . '" class="regular-text" style="max-width:14em" autocomplete="one-time-code" spellcheck="false" required> ';
		}
		echo '<button class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/** Users → Two-step sign-in: the signed-in person's own account. */
	public static function render() {
		$uid  = (int) get_current_user_id();
		$user = wp_get_current_user();
		// A note after this screen's own redirect (no form, nothing changed): sanitized as read, only one of the fixed notes is shown.
		$msg  = isset( $_GET['drx_msg'] ) ? sanitize_key( wp_unslash( $_GET['drx_msg'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$on   = self::is_on( $uid );
		$show = DoctorX_Hardening_Hold::take_for( $uid, 'show' ); // Shown once.
		$new  = null !== $show ? array_filter( explode( ' ', self::unseal( (string) $show ) ) ) : array();
		$stale   = $on && ! self::readable( $uid ); // The site's security keys changed: the old secret cannot be read.
		$pending = ( $on && ! $stale ) ? '' : self::unseal( (string) get_user_meta( $uid, self::META_PENDING, true ) );
		$until   = self::lock_until( $uid );
		$why     = self::stopped_why();
		$notes   = array(
			'wrong'  => array(
				'error',
				$stale && '' === $pending
					? __( 'That is not one of your backup codes. A code from the app cannot be checked on this site until you have set two-step sign-in up again.', 'doctorx-hardening' )
					: ( '' !== $pending
						? __( 'That code is not right. Use the code of the entry you have just added to the app (an older entry for this site no longer works). The app shows a new one every 30 seconds.', 'doctorx-hardening' )
						: __( 'That code is not right. The app shows a new one every 30 seconds, and each works once. If it keeps failing, check that your phone sets its clock automatically.', 'doctorx-hardening' ) ),
			),
			'locked' => array(
				'error',
				$until > 0
					/* translators: %s: "until 4:31 pm (14 mins from now)" */
					? sprintf( __( 'Too many wrong codes. The codes are locked %s. A new password opens the lock at once.', 'doctorx-hardening' ), self::until_words( $until ) )
					: __( 'Too many wrong codes, so the codes were locked: for up to fifteen minutes after five wrong ones, and for up to a day after twenty in 24 hours.', 'doctorx-hardening' ),
			),
			'on'     => array( 'success', __( 'Two-step sign-in is on. Save your backup codes now: they are shown only this once.', 'doctorx-hardening' ) ),
			'codes'  => array( 'success', __( 'New backup codes are below, shown only this once. The old ones no longer work.', 'doctorx-hardening' ) ),
			'off'    => array( 'success', __( 'Two-step sign-in is off for your account.', 'doctorx-hardening' ) ),
		);
		?>
		<div class="wrap drx-two-step">
			<h1><?php esc_html_e( 'Two-step sign-in', 'doctorx-hardening' ); ?></h1>
			<?php if ( isset( $notes[ $msg ] ) ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notes[ $msg ][0] ); ?> inline"><p><?php echo esc_html( $notes[ $msg ][1] ); ?></p></div>
			<?php endif; ?>
			<?php if ( 'line' === $why ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'Two-step sign-in is switched off for everybody on this site by a line in wp-config.php (DOCTORX_HARDENING_NO_TWO_STEP). Nobody is asked for a code until that line is removed.', 'doctorx-hardening' ); ?></p></div>
			<?php elseif ( '' !== $why ) : ?>
				<div class="notice notice-warning inline" id="drx-two-step-stopped"><p><?php echo esc_html( __( 'Nobody is asked for a code on this site right now, so signing in takes only the password.', 'doctorx-hardening' ) . ' ' . self::stopped_words( $why ) ); ?></p></div>
			<?php endif; ?>
			<p class="description" style="max-width:760px"><?php esc_html_e( 'A stolen or guessed password is how most sites are broken into. With two-step sign-in, signing in to your account takes your password and a six-digit code that only your phone can show. It is for your account alone: each person switches it on for themselves.', 'doctorx-hardening' ); ?></p>

			<?php if ( $new ) : ?>
				<div class="card" id="drx-backup-codes" style="max-width:760px">
					<h2><?php esc_html_e( 'Your backup codes', 'doctorx-hardening' ); ?></h2>
					<p><?php esc_html_e( 'Each code signs you in once when you do not have your phone. Print them or write them down and keep them away from your phone. They are not shown again: leave this screen and they are gone.', 'doctorx-hardening' ); ?></p>
					<pre style="font-size:16px;line-height:1.7;columns:2;max-width:28em"><?php echo esc_html( implode( "\n", $new ) ); ?></pre>
					<p><button type="button" class="button" data-drxh-print="1"><?php esc_html_e( 'Print this screen', 'doctorx-hardening' ); ?></button></p>
				</div>
			<?php endif; ?>

			<?php if ( $stale ) : ?>
				<div class="notice notice-warning inline" id="drx-two-step-stale"><p><?php esc_html_e( 'This site\'s security keys were changed, so the codes from your authenticator app can no longer be checked here. Until you set it up again, only your backup codes sign you in. Setting up again gives you a new key to scan and new backup codes. Delete the old entry for this site from your app.', 'doctorx-hardening' ); ?></p></div>
			<?php endif; ?>
			<?php if ( $on && ! $stale ) : ?>
				<h2><?php echo esc_html( '' === $why ? __( 'It is on for your account', 'doctorx-hardening' ) : __( 'It is set up for your account', 'doctorx-hardening' ) ); ?></h2>
				<p>
					<?php
					/* translators: 1: date, 2: number of backup codes */
					echo esc_html( sprintf( _n( 'On since %1$s. You have %2$d backup code left.', 'On since %1$s. You have %2$d backup codes left.', self::codes_left( $uid ), 'doctorx-hardening' ), wp_date( get_option( 'date_format' ), (int) get_user_meta( $uid, self::META_ON, true ) ), self::codes_left( $uid ) ) );
					?>
				</p>
				<h3><?php esc_html_e( 'Make new backup codes', 'doctorx-hardening' ); ?></h3>
				<p class="description"><?php esc_html_e( 'When you have used most of them, or think somebody has seen them. The old ones stop working.', 'doctorx-hardening' ); ?></p>
				<?php self::form( 'codes', __( 'Make new backup codes', 'doctorx-hardening' ), true ); ?>
				<h3><?php esc_html_e( 'New phone?', 'doctorx-hardening' ); ?></h3>
				<p class="description" style="max-width:760px"><?php esc_html_e( 'Switch two-step sign-in off below, with a code from the old phone or a backup code, and set it up again with the new one. If you have neither, another administrator of this site can switch it off for you on your profile. If you are the only administrator, your web host can help: the file readme.txt of the DoctorX Hardening plugin says how, under "I lost my phone and my backup codes" (it lies in the plugin\'s folder on the server, usually wp-content/plugins/doctorx-hardening).', 'doctorx-hardening' ); ?></p>
				<h3><?php esc_html_e( 'Switch it off', 'doctorx-hardening' ); ?></h3>
				<?php if ( self::bypassed() ) : ?>
					<p class="description" id="drx-two-step-way-out" style="max-width:760px"><?php esc_html_e( 'While the line in wp-config.php is there, you can switch it off for your account without a code: this is the way out when the phone and the backup codes are both lost. Set it up again afterwards, and take the line out of wp-config.php.', 'doctorx-hardening' ); ?></p>
					<?php self::form( 'off', __( 'Switch two-step sign-in off', 'doctorx-hardening' ), false ); ?>
				<?php else : ?>
					<?php self::form( 'off', __( 'Switch two-step sign-in off', 'doctorx-hardening' ), true ); ?>
				<?php endif; ?>
			<?php elseif ( '' !== $pending ) : ?>
				<h2><?php esc_html_e( 'Set it up', 'doctorx-hardening' ); ?></h2>
				<ol style="max-width:760px">
					<li><?php esc_html_e( 'Open an authenticator app on your phone. Any app that makes six-digit sign-in codes will do. Your phone\'s app shop has several free ones, and many password managers can do it too.', 'doctorx-hardening' ); ?></li>
					<li><?php esc_html_e( 'In the app, add an account and scan this code:', 'doctorx-hardening' ); ?>
						<div id="drx-qr" data-label="<?php esc_attr_e( 'Code picture for your authenticator app', 'doctorx-hardening' ); ?>" data-uri="<?php echo esc_attr( DoctorX_Hardening_TOTP::uri( $pending, $user->user_login, wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) ) ); ?>" style="margin:10px 0;min-height:40px"></div>
						<?php esc_html_e( 'Or type this key into the app by hand (choose "time-based"):', 'doctorx-hardening' ); ?>
						<code id="drx-secret" style="font-size:15px;user-select:all"><?php echo esc_html( trim( chunk_split( $pending, 4, ' ' ) ) ); ?></code></li>
					<li><?php esc_html_e( 'Type the six-digit code the app now shows, to prove it works:', 'doctorx-hardening' ); ?>
						<?php self::form( 'confirm', __( 'Switch two-step sign-in on', 'doctorx-hardening' ), true, 'button button-primary' ); ?></li>
				</ol>
				<p class="description" style="max-width:760px"><?php esc_html_e( 'The code picture is drawn on this screen by your own browser. The key is sent nowhere. Nothing changes for your account until step 3 succeeds.', 'doctorx-hardening' ); ?></p>
				<?php self::form( 'cancel', __( 'Cancel', 'doctorx-hardening' ) ); ?>
			<?php elseif ( $stale ) : ?>
				<?php self::form( 'start', __( 'Set up two-step sign-in again', 'doctorx-hardening' ), false, 'button button-primary' ); ?>
				<h3><?php esc_html_e( 'Or switch it off', 'doctorx-hardening' ); ?></h3>
				<p class="description" style="max-width:760px"><?php esc_html_e( 'If you would rather not set it up again, one of your backup codes switches it off. Signing in then takes only your password.', 'doctorx-hardening' ); ?></p>
				<?php self::form( 'off', __( 'Switch two-step sign-in off', 'doctorx-hardening' ), ! self::bypassed(), 'button', __( 'One of your backup codes', 'doctorx-hardening' ) ); ?>
			<?php else : ?>
				<h2><?php esc_html_e( 'It is off for your account', 'doctorx-hardening' ); ?></h2>
				<p style="max-width:760px"><?php esc_html_e( 'You need a phone with an authenticator app. Setting up takes about two minutes, and you get ten backup codes for the day the phone is not at hand.', 'doctorx-hardening' ); ?></p>
				<?php self::form( 'start', __( 'Set up two-step sign-in', 'doctorx-hardening' ), false, 'button button-primary' ); ?>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Good to know', 'doctorx-hardening' ); ?></h2>
			<ul class="ul-disc" style="max-width:760px">
				<li><?php esc_html_e( 'Apps that sign in for you (the WordPress phone app, a backup service) do not use this code. Give each its own application password, at the bottom of your profile (if there is no "Application Passwords" section there, another plugin or your web host has switched them off). Application passwords you made before switching this on keep working.', 'doctorx-hardening' ); ?></li>
				<li><?php esc_html_e( 'A code works once. Five wrong codes in fifteen minutes lock the second step until the oldest of them is fifteen minutes old, and twenty in 24 hours until the oldest is a day old. The page says until when. A right code does not wipe the day\'s count. While it is locked you cannot sign in either. A new password opens the lock ("Lost your password?" on the sign-in page).', 'doctorx-hardening' ); ?></li>
				<li><?php esc_html_e( 'You are told by email when two-step sign-in is switched on or off for your account, when a backup code is used, and when a wrong code is typed after your password (once a day at most).', 'doctorx-hardening' ); ?></li>
				<li><?php esc_html_e( 'An administrator of this site can switch two-step sign-in off for everybody, on Settings → Hardening or by deactivating the plugin. You are told by email when that is done.', 'doctorx-hardening' ); ?></li>
			</ul>
		</div>
		<?php
	}
}
