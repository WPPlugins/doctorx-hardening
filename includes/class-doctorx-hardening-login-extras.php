<?php
/**
 * Sign-in extras: blocked user names, no administrator made through registration, strong passwords, passwords known
 * from data breaches, reCAPTCHA v3 on the sign-in forms and "remember this device" after a two-step sign-in.
 * Each is off until ticked on Settings > Hardening > Sign-in extras and alerts, and each says how to undo it.
 *
 * Nothing here runs on an ordinary page view: the hooks are on the sign-in forms, the profile screen and role changes.
 * Two outside services may be asked, each only while its part is on and only while somebody signs in or chooses a
 * password: Have I Been Pwned (the first five characters of the password's SHA-1, nothing else) and Google reCAPTCHA.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Login_Extras {

	const OPTION        = 'doctorx_hardening_login';
	const META_DEVICES  = '_drxh_devices';
	const META_BREACHED = '_drxh_breached';
	const META_SEEN     = '_drxh_seen';
	const COOKIE        = 'drxh_device_';
	const NONCE         = 'drxh_login_form';
	const NONCE_FIELD   = 'drxh_lf';
	const TOKEN_FIELD   = 'drxh_rc';
	const RC_SITE       = 'login:recaptcha_site';
	const RC_SECRET     = 'login:recaptcha_secret';
	const MAX_DEVICES   = 20;

	/** @var array|null Settings, read once per request. */
	private static $settings = null;

	/** @var bool A sign-in form is being handled (wp_signon() fired wp_authenticate). */
	private static $signon = false;

	/** @var array reCAPTCHA verdicts of this request, by form. */
	private static $verdicts = array();

	/** @var array Breach lookups of this request (memory only), by SHA-1. */
	private static $lookups = array();

	/** @var bool A role change made by this class is under way. */
	private static $reverting = false;

	/** @var array "user|role" of the roles taken back in this request: said once (WordPress's set_role() fires add_user_role and then set_user_role). */
	private static $taken = array();

	/** @var array User ids given Subscriber in this request only because no role was left. */
	private static $fallback = array();

	/** @var bool A password typed on a form was already judged in this request. */
	private static $judged = false;

	public static function defaults() {
		return array(
			'blocked_names_on'    => 0,
			'blocked_names'       => '',
			'block_admin_reg'     => 0,
			'strong_pw'           => 0,
			'strong_who'          => 'pubs',
			'breach_pw'           => 0,
			'breach_who'          => 'admins',
			'recaptcha'           => 0,
			'recaptcha_threshold' => 0.5,
			'recaptcha_test'      => 0,
			'remember'            => 0,
			'remember_days'       => 30,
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
		foreach ( array( 'blocked_names_on', 'block_admin_reg', 'strong_pw', 'breach_pw', 'recaptcha', 'recaptcha_test', 'remember' ) as $k ) {
			$s[ $k ] = empty( $s[ $k ] ) ? 0 : 1;
		}
		$s['strong_who']          = 'all' === $s['strong_who'] ? 'all' : 'pubs';
		$s['breach_who']          = 'pubs' === $s['breach_who'] ? 'pubs' : 'admins';
		$s['recaptcha_threshold'] = min( 1.0, max( 0.0, round( (float) $s['recaptcha_threshold'], 1 ) ) );
		$s['remember_days']       = min( 365, max( 1, (int) $s['remember_days'] ) );
		$s['blocked_names']       = implode( "\n", self::name_list( (string) $s['blocked_names'] ) );
		return $s;
	}

	/**
	 * A list of user names as typed: one per line (or comma), lower case, each cleaned as WordPress cleans a name.
	 *
	 * @param string $raw Text.
	 * @return string[]
	 */
	public static function name_list( $raw ) {
		$out = array();
		foreach ( preg_split( '/[\r\n,]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY ) as $one ) {
			$one = strtolower( trim( sanitize_user( trim( $one ) ) ) );
			if ( '' !== $one ) {
				$out[] = mb_substr( $one, 0, 60 );
			}
		}
		return array_slice( array_values( array_unique( $out ) ), 0, 500 );
	}

	/**
	 * Store settings (merged with what is kept). Loaded with the site's other settings.
	 *
	 * @param array $s Some or all settings.
	 */
	public static function save( array $s ) {
		$now = self::within_limits( array_merge( self::settings(), array_intersect_key( $s, self::defaults() ) ) );
		update_option( self::OPTION, $now, true );
		self::$settings = null;
	}

	/** Forget what was read in this request (the option changed). */
	public static function forget() {
		self::$settings = null;
	}

	public static function on( $key ) {
		$s = self::settings();
		return ! empty( $s[ $key ] );
	}

	public static function init() {
		add_action( 'update_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		add_action( 'add_option_' . self::OPTION, array( __CLASS__, 'forget' ) );
		$s = self::settings();
		if ( $s['blocked_names_on'] ) {
			add_action( 'wp_login_failed', array( __CLASS__, 'would_have_blocked' ), 11, 2 );
		}
		if ( $s['block_admin_reg'] ) {
			add_filter( 'registration_errors', array( __CLASS__, 'no_admin_name' ), 10, 2 );
			add_filter( 'woocommerce_registration_errors', array( __CLASS__, 'no_admin_name' ), 10, 2 );
			add_filter( 'wpmu_validate_user_signup', array( __CLASS__, 'no_admin_signup' ) );
			add_action( 'set_user_role', array( __CLASS__, 'role_set' ), 0, 3 );
			add_action( 'add_user_role', array( __CLASS__, 'role_added' ), 0, 2 );
		}
		if ( $s['strong_pw'] || $s['breach_pw'] ) {
			add_action( 'user_profile_update_errors', array( __CLASS__, 'profile_password' ), 0, 3 );
			add_action( 'validate_password_reset', array( __CLASS__, 'reset_password_check' ), 10, 2 );
			add_action( 'password_reset', array( __CLASS__, 'last_check' ), 0, 2 );
		}
		if ( $s['breach_pw'] ) {
			add_action( 'wp_authenticate', array( __CLASS__, 'note_signon' ), 1 );
			add_action( 'wp_login_failed', array( __CLASS__, 'signon_over' ), 1 );
			add_filter( 'authenticate', array( __CLASS__, 'breach_at_sign_in' ), 100, 3 );
			add_filter( 'login_redirect', array( __CLASS__, 'to_password_change' ), 100, 3 );
			add_action( 'admin_notices', array( __CLASS__, 'breached_notice' ) );
		}
		if ( $s['breach_pw'] || class_exists( 'DoctorX_Hardening_Notify', false ) && DoctorX_Hardening_Notify::wants_seen() ) {
			add_action( 'wp_login', array( __CLASS__, 'note_seen' ), 20, 2 );
		}
		if ( $s['recaptcha'] ) { // The keys are read only where they are used (the sign-in page), never on an ordinary page view.
			add_action( 'wp_authenticate', array( __CLASS__, 'note_signon' ), 1 );
			add_action( 'wp_login_failed', array( __CLASS__, 'signon_over' ), 1 );
			add_action( 'login_enqueue_scripts', array( __CLASS__, 'recaptcha_script' ) );
			add_action( 'login_form', array( __CLASS__, 'token_fields' ) );
			add_action( 'register_form', array( __CLASS__, 'token_fields' ) );
			add_action( 'lostpassword_form', array( __CLASS__, 'token_fields' ) );
			add_filter( 'doctorx_hardening_sign_in_needs_mail_code', array( __CLASS__, 'needs_mail_code' ), 10, 2 );
			add_filter( 'registration_errors', array( __CLASS__, 'recaptcha_register' ), 20, 3 );
			add_action( 'lostpassword_post', array( __CLASS__, 'recaptcha_lost_password' ), 10, 2 );
			DoctorX_Hardening_Two_Step::init_mail_step();
		}
		if ( $s['remember'] ) {
			add_filter( 'doctorx_hardening_two_step_remembered', array( __CLASS__, 'remembered' ), 10, 2 );
			add_action( 'doctorx_hardening_two_step_remember_device', array( __CLASS__, 'remember_device' ) );
			add_action( 'doctorx_hardening_two_step_form', array( __CLASS__, 'device_box' ) );
		}
		// The list of remembered devices is shown and ended even after "remember" is switched off.
		add_action( 'show_user_profile', array( __CLASS__, 'devices_part' ), 20 );
		add_action( 'edit_user_profile', array( __CLASS__, 'devices_part' ), 20 );
		add_action( 'personal_options_update', array( __CLASS__, 'devices_forget_posted' ) );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'devices_forget_posted' ) );
		add_action( 'wp_ajax_destroy-sessions', array( __CLASS__, 'signed_out_everywhere' ), 0 );
		add_action( 'doctorx_hardening_two_step_switched', array( __CLASS__, 'two_step_switched' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'password_changed_maybe' ), 10, 2 );
		add_action( 'wp_set_password', array( __CLASS__, 'password_set' ), 10, 2 );
	}

	/* ------------------------------------------------------------------ shared */

	/** wp_signon() asks: a sign-in form, not a cookie being read. */
	public static function note_signon() {
		self::$signon = true;
	}

	public static function signon_over() {
		self::$signon = false;
	}

	/** @return bool A sign-in typed in a browser (not XML-RPC, the REST API or a background request). */
	private static function browser_form() {
		return self::$signon
			&& ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
			&& ! ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			&& ! wp_doing_ajax();
	}

	/**
	 * Write a line to the activity record (when it is on).
	 *
	 * @param string $text  Plain words, no secret.
	 * @param string $level 'info', 'notice' or 'warning'.
	 */
	private static function log( $text, $level = 'notice' ) {
		do_action( 'doctorx_hardening_activity_log', $text, array( '_initiator' => 'wp', 'ip' => DoctorX_Hardening_Guard::ip() ), $level, 'DoctorXSignInGuard' );
	}

	/** @return string The address, kept as a keyed mark: the list of a person's earlier addresses never holds the address itself. */
	private static function address_mark( $ip ) {
		return substr( hash_hmac( 'sha256', (string) $ip, wp_salt( 'auth' ) . 'drxh-seen' ), 0, 16 );
	}

	/**
	 * Has this person signed in from this address before (within 90 days)?
	 *
	 * @param int    $user_id User.
	 * @param string $ip      Address.
	 * @return bool
	 */
	public static function seen_before( $user_id, $ip ) {
		$seen = get_user_meta( (int) $user_id, self::META_SEEN, true );
		$mark = self::address_mark( $ip );
		return is_array( $seen ) && isset( $seen[ $mark ] ) && (int) $seen[ $mark ] > time() - 90 * DAY_IN_SECONDS;
	}

	/**
	 * Was the remembered-device cookie of this browser shown for this person (a known device)?
	 *
	 * @param WP_User $user Person.
	 * @return bool
	 */
	public static function known_device( $user ) {
		return '' !== self::device_from_cookie( $user );
	}

	/**
	 * Remember the address of a sign-in (as a keyed mark), at most 20 of them.
	 *
	 * @param string  $login User name.
	 * @param WP_User $user  Person.
	 */
	public static function note_seen( $login, $user = null ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$seen = get_user_meta( $user->ID, self::META_SEEN, true );
		$seen = is_array( $seen ) ? $seen : array();
		$seen[ self::address_mark( DoctorX_Hardening_Guard::ip() ) ] = time();
		arsort( $seen );
		update_user_meta( $user->ID, self::META_SEEN, array_slice( $seen, 0, 20, true ) );
	}

	/* ------------------------------------------------------------------ blocked user names */

	/**
	 * Is this name on the list of blocked user names (while that list is switched on)?
	 *
	 * @param string $username What was typed.
	 * @return bool
	 */
	public static function blocked_name( $username ) {
		$s = self::settings();
		if ( empty( $s['blocked_names_on'] ) || '' === $s['blocked_names'] ) {
			return false;
		}
		$name = strtolower( trim( sanitize_user( (string) $username ) ) );
		return '' !== $name && in_array( $name, explode( "\n", $s['blocked_names'] ), true );
	}

	/**
	 * A blocked name tried from an address that is never paused (trusted, the server, a private network): let through
	 * and written down as "would have blocked".
	 *
	 * @param string   $username What was typed.
	 * @param WP_Error $error    Why it failed.
	 */
	public static function would_have_blocked( $username, $error = null ) {
		$code = $error instanceof WP_Error ? $error->get_error_code() : '';
		if ( ! in_array( $code, array( 'invalid_username', 'invalid_email' ), true ) || ! self::blocked_name( $username ) ) {
			return;
		}
		$ip = DoctorX_Hardening_Guard::ip();
		if ( DoctorX_Hardening_Guard::never_paused( $ip ) ) {
			/* translators: %s: the name that was typed (cut short) */
			self::log( sprintf( __( 'Would have blocked: a blocked user name (%s) was tried from a trusted or private address, which is never paused.', 'doctorx-hardening' ), mb_substr( sanitize_user( (string) $username ), 0, 40 ) ) );
		} elseif ( '' !== DoctorX_Hardening_Guard::lockout_state() ) {
			/* translators: %s: the name that was typed (cut short) */
			self::log( sprintf( __( 'Not blocked: a blocked user name (%s) was tried, but the password-guess lockout is not working on this site, and it does the pausing.', 'doctorx-hardening' ), mb_substr( sanitize_user( (string) $username ), 0, 40 ) ) );
		}
	}

	/* ------------------------------------------------------------------ no administrator through registration */

	/** @return bool The name "admin" (with or without digits) or "administrator", which nobody may register. */
	private static function admin_name( $login ) {
		$login = strtolower( trim( (string) $login ) );
		return 1 === preg_match( '/^admin\d*$/', $login ) || 'administrator' === $login;
	}

	/**
	 * Filter registration_errors (and WooCommerce's): the name "admin" is refused.
	 *
	 * @param WP_Error $errors Errors so far.
	 * @param string   $login  The name asked for.
	 * @return WP_Error
	 */
	public static function no_admin_name( $errors, $login = '' ) {
		if ( $errors instanceof WP_Error && self::admin_name( $login ) ) {
			$errors->add( 'drxh_admin_name', __( 'That user name cannot be registered here. Choose another one.', 'doctorx-hardening' ) );
		}
		return $errors;
	}

	/**
	 * Filter wpmu_validate_user_signup: the same on a network.
	 *
	 * @param array $result What WordPress made of the sign-up.
	 * @return array
	 */
	public static function no_admin_signup( $result ) {
		if ( is_array( $result ) && isset( $result['user_name'], $result['errors'] ) && $result['errors'] instanceof WP_Error && self::admin_name( $result['user_name'] ) ) {
			$result['errors']->add( 'user_name', __( 'That user name cannot be registered here. Choose another one.', 'doctorx-hardening' ) );
		}
		return $result;
	}

	/**
	 * Is this role one that runs the site (administrator, or any role that can change settings, users or plugins)?
	 *
	 * @param string $role Role name.
	 * @return bool
	 */
	public static function admin_like( $role ) {
		if ( 'administrator' === $role ) {
			return true;
		}
		$r = get_role( (string) $role );
		if ( ! $r ) {
			return false;
		}
		foreach ( array( 'manage_options', 'promote_users', 'create_users', 'edit_users', 'delete_users', 'activate_plugins', 'install_plugins', 'edit_plugins', 'edit_themes', 'update_core' ) as $cap ) {
			if ( $r->has_cap( $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/** @return bool Who may give such a role now: an administrator, WP-CLI, the installer, a network's super admin. */
	private static function allowed_actor() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_installing() || ( is_multisite() && is_super_admin() ) || ( current_user_can( 'promote_users' ) && current_user_can( 'manage_options' ) ) ) {
			return true;
		}
		/**
		 * Let code of your own give an administrator's role where nobody signed in asks for it (a sign-in service
		 * that makes accounts, for example). False by default.
		 *
		 * @param bool $allow Allow it.
		 */
		return (bool) apply_filters( 'doctorx_hardening_allow_admin_role', false );
	}

	/**
	 * Action set_user_role: a role that runs the site, given by registration or by somebody who is not an
	 * administrator, is taken back. The person keeps the roles they had (or Subscriber when they had none).
	 *
	 * @param int      $user_id   User.
	 * @param string   $role      The new role.
	 * @param string[] $old_roles The roles before.
	 */
	public static function role_set( $user_id, $role, $old_roles = array() ) {
		if ( self::$reverting || '' === (string) $role || ! self::admin_like( $role ) || in_array( $role, (array) $old_roles, true ) || self::allowed_actor() ) {
			return; // (A role the person had already is no new grant: an administrator whose other roles are cleared keeps it.)
		}
		self::take_back( (int) $user_id, (string) $role, (array) $old_roles );
	}

	/**
	 * Action add_user_role: the same for a role added beside others.
	 *
	 * @param int    $user_id User.
	 * @param string $role    The role added.
	 */
	public static function role_added( $user_id, $role ) {
		if ( self::$reverting || ! self::admin_like( $role ) || self::allowed_actor() ) {
			return;
		}
		self::take_back( (int) $user_id, (string) $role, array() );
	}

	private static function take_back( $user_id, $role, array $old_roles ) {
		$u = new WP_User( $user_id );
		if ( ! $u->exists() ) {
			return;
		}
		$had             = in_array( $role, (array) $u->roles, true );
		self::$reverting = true;
		if ( $had ) {
			$u->remove_role( $role );
		}
		$back = false;
		foreach ( $old_roles as $r ) {
			if ( $r !== $role && ! in_array( $r, (array) $u->roles, true ) && get_role( $r ) ) {
				$u->add_role( $r );
				$back = true;
			}
		}
		if ( $back && ! empty( self::$fallback[ $user_id ] ) && ! in_array( 'subscriber', $old_roles, true ) ) {
			$u->remove_role( 'subscriber' ); // Given a moment ago only because no role was left; the roles they had are back.
		}
		if ( empty( $u->roles ) && get_role( 'subscriber' ) ) {
			$u->add_role( 'subscriber' );
			self::$fallback[ $user_id ] = true;
		}
		self::$reverting = false;
		$key             = $user_id . '|' . $role;
		if ( ! $had || isset( self::$taken[ $key ] ) ) {
			return; // Already taken back and said (one change fires two of WordPress's role actions).
		}
		self::$taken[ $key ] = true;
		/* translators: 1: a role, 2: a user name */
		self::log( sprintf( __( 'Refused: the role %1$s was given to %2$s by somebody who is not an administrator (or by registration), and was taken back.', 'doctorx-hardening' ), $role, $u->user_login ), 'warning' );
		do_action( 'doctorx_hardening_security_event', 'admin_role_refused', $u->user_login, array( sprintf( 'Role refused: %s', $role ), sprintf( 'Account: %s', $u->user_login ) ), 'high' );
	}

	/* ------------------------------------------------------------------ passwords */

	/** @return string[] The plain rules of a strong password, for messages and the settings screen. */
	public static function strong_rules() {
		return array(
			__( 'at least 12 characters', 'doctorx-hardening' ),
			__( 'small and capital letters, a number and a symbol', 'doctorx-hardening' ),
			__( 'not the user name, not the word password or wordpress', 'doctorx-hardening' ),
			__( 'no character three times in a row, no run like abcd or 123', 'doctorx-hardening' ),
		);
	}

	/**
	 * Is a password strong enough (the rules Wordfence uses)?
	 *
	 * @param string $pass     Password.
	 * @param string $username User name.
	 * @return bool
	 */
	public static function strong( $pass, $username = '' ) {
		$pass  = trim( (string) $pass );
		$lower = strtolower( $pass );
		$len   = strlen( $lower );
		if ( $len < 12 || ( '' !== (string) $username && strtolower( (string) $username ) === $lower ) ) {
			return false;
		}
		if ( preg_match( '/(?:password|passwd|mypass|wordpress)/i', $pass ) || preg_match( '/(.)\1{2,}/', $lower ) ) {
			return false;
		}
		$last = null;
		$run  = 1;
		$alpha = true;
		for ( $i = 0; $i < $len; $i++ ) {
			$cur = ord( $lower[ $i ] );
			if ( null !== $last && 1 === abs( $cur - $last ) ) {
				$alpha = $alpha && $lower[ $i ] >= 'a' && $lower[ $i ] <= 'z'; // A letter (no ctype: some hosts leave that extension out).
				++$run;
				if ( $run > ( $alpha ? 3 : 2 ) ) {
					return false;
				}
			} else {
				$run   = 1;
				$alpha = true;
			}
			$last = $cur;
		}
		foreach ( array( '/[a-z]/', '/[A-Z]/', '/[0-9]/', '/[^a-zA-Z0-9]/' ) as $kind ) {
			if ( ! preg_match( $kind, $pass ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Is the password of this person (or of a new account with this role) held to the rules?
	 *
	 * @param string   $which 'strong' or 'breach'.
	 * @param int      $user_id User (0: a new account).
	 * @param string[] $roles   The roles it will have, when known.
	 * @return bool
	 */
	private static function applies( $which, $user_id, array $roles = array() ) {
		$s = self::settings();
		if ( 'strong' === $which && empty( $s['strong_pw'] ) || 'breach' === $which && empty( $s['breach_pw'] ) ) {
			return false;
		}
		if ( 'strong' === $which && 'all' === $s['strong_who'] ) {
			return true;
		}
		$cap = ( 'breach' === $which && 'admins' === $s['breach_who'] ) ? 'manage_options' : 'publish_posts';
		foreach ( $roles as $role ) {
			$r = get_role( (string) $role );
			if ( $r && ( $r->has_cap( $cap ) || $r->has_cap( 'manage_options' ) ) ) {
				return true;
			}
		}
		if ( $user_id <= 0 ) {
			return empty( $roles ); // A new account whose role is not known yet is held to the rules (as Wordfence does).
		}
		return user_can( $user_id, $cap ) || user_can( $user_id, 'manage_options' ) || ( is_multisite() && is_super_admin( $user_id ) );
	}

	/**
	 * Look a password up in Have I Been Pwned's list of passwords from data breaches. Only the first five characters
	 * of its SHA-1 are sent (k-anonymity); the answer is a list of endings, compared here. Remembered in this request
	 * only: the password and its hash are never stored.
	 *
	 * @param string $password Password.
	 * @return bool|null True: on the list. False: not. Null: the lookup failed (then nothing is refused).
	 */
	public static function leaked( $password ) {
		$sha1 = strtoupper( sha1( (string) $password ) );
		if ( array_key_exists( $sha1, self::$lookups ) ) {
			return self::$lookups[ $sha1 ];
		}
		if ( ! self::may_connect() ) {
			return null; // A website set up not to send asks nobody: counted as a failed lookup, so nothing is refused.
		}
		$r = wp_remote_get(
			'https://api.pwnedpasswords.com/range/' . substr( $sha1, 0, 5 ),
			array(
				'timeout'    => 3,
				'user-agent' => 'DoctorX-Hardening',
				'headers'    => array( 'Add-Padding' => 'true' ),
			)
		);
		$found = null;
		if ( ! is_wp_error( $r ) && 200 === (int) wp_remote_retrieve_response_code( $r ) ) {
			$found = false;
			$end   = substr( $sha1, 5 );
			foreach ( preg_split( '/\r?\n/', (string) wp_remote_retrieve_body( $r ) ) as $line ) {
				$p = explode( ':', trim( $line ) );
				if ( 2 === count( $p ) && (int) $p[1] > 0 && hash_equals( $end, strtoupper( $p[0] ) ) ) {
					$found = true;
					break;
				}
			}
		}
		self::$lookups[ $sha1 ] = $found;
		return $found;
	}

	/**
	 * What is wrong with a new password, in plain words ('' when nothing).
	 *
	 * @param string   $pass     The new password.
	 * @param string   $username User name.
	 * @param int      $user_id  User (0: a new account).
	 * @param string[] $roles    Its roles, when known.
	 * @return string
	 */
	public static function password_problem( $pass, $username, $user_id, array $roles = array() ) {
		if ( '' === (string) $pass ) {
			return '';
		}
		if ( self::applies( 'strong', $user_id, $roles ) && ! self::strong( $pass, $username ) ) {
			/* translators: %s: the rules, joined by semicolons */
			return sprintf( __( 'This password is too weak. Choose one with %s.', 'doctorx-hardening' ), implode( '; ', self::strong_rules() ) );
		}
		if ( self::applies( 'breach', $user_id, $roles ) && true === self::leaked( $pass ) ) {
			return __( 'This password is on public lists of passwords from data breaches, which attackers try first. Choose another one.', 'doctorx-hardening' );
		}
		return '';
	}

	/**
	 * Action user_profile_update_errors: a new password chosen on a profile or for a new account.
	 *
	 * @param WP_Error $errors Errors so far.
	 * @param bool     $update Whether it is an existing account.
	 * @param object   $user   What the screen sends (the new password in user_pass, only when one was typed).
	 */
	public static function profile_password( $errors, $update, $user ) {
		if ( ! ( $errors instanceof WP_Error ) || ! is_object( $user ) || empty( $user->user_pass ) || $errors->get_error_data( 'pass' ) ) {
			return;
		}
		$id    = $update && ! empty( $user->ID ) ? (int) $user->ID : 0;
		$roles = ! empty( $user->role ) ? array( (string) $user->role ) : array();
		$old   = $id ? get_userdata( $id ) : false;
		$login = ! empty( $user->user_login ) ? (string) $user->user_login : ( $old ? (string) $old->user_login : '' );
		$why   = self::password_problem( wp_unslash( (string) $user->user_pass ), $login, $id, $roles ); // WordPress hands it on with slashes added.
		if ( '' !== $why ) {
			$errors->add( 'pass', $why, array( 'form-field' => 'pass1' ) );
		}
		self::$judged = true;
	}

	/** The mark that tells this plugin a sign-in form, reset form or registration form came from this site. */
	public static function nonce_field() {
		echo '<input type="hidden" name="' . esc_attr( self::NONCE_FIELD ) . '" value="' . esc_attr( wp_create_nonce( self::NONCE ) ) . '">';
	}

	/**
	 * Action validate_password_reset: the new password typed on the reset form.
	 *
	 * @param WP_Error         $errors Errors so far.
	 * @param WP_User|WP_Error $user   Whose password it is.
	 */
	public static function reset_password_check( $errors, $user ) {
		// The form fires this when it is shown too: only a sent password is looked at. It is read as it was typed
		// (filter_input gives the request's own value, without the slashes WordPress adds), only to be judged here.
		$pass = filter_input( INPUT_POST, 'pass1', FILTER_UNSAFE_RAW );
		if ( ! is_string( $pass ) || '' === $pass || ! ( $errors instanceof WP_Error ) || ! ( $user instanceof WP_User ) || $errors->has_errors() ) {
			return; // Nothing read here (or a form of another making): last_check() still looks at the password before it is stored.
		}
		$why  = self::password_problem( $pass, $user->user_login, $user->ID );
		if ( '' !== $why ) {
			$errors->add( 'password_reset_mismatch', $why );
		}
		self::$judged = true;
	}

	/**
	 * Action password_reset, the last moment before a reset password is stored: a form of another plugin's making
	 * that calls reset_password() is held to the same rules (the person is sent back with the reason).
	 *
	 * @param WP_User $user Whose password it is.
	 * @param string  $pass The new password.
	 */
	public static function last_check( $user, $pass = '' ) {
		if ( self::$judged || ! ( $user instanceof WP_User ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return; // Judged on the form already, or set at the server's console.
		}
		$why = self::password_problem( wp_unslash( (string) $pass ), $user->user_login, $user->ID );
		if ( '' !== $why ) {
			wp_die( esc_html( $why ), esc_html__( 'Choose another password', 'doctorx-hardening' ), array( 'response' => 400, 'back_link' => true ) );
		}
	}

	/**
	 * Filter authenticate (after the password was found right): a password on the breach lists is refused at
	 * sign-in, with a link to reset it. From a trusted or private address, or one this person signed in from
	 * before, the sign-in goes on and the person is sent to change it. A failed lookup never refuses.
	 *
	 * @param WP_User|WP_Error|null $user     What the earlier checks made of it.
	 * @param string                $username What was typed as the name.
	 * @param string                $password What was typed as the password.
	 * @return WP_User|WP_Error|null
	 */
	public static function breach_at_sign_in( $user, $username = '', $password = '' ) {
		if ( ! ( $user instanceof WP_User ) || '' === (string) $password || ! self::browser_form() || ! self::applies( 'breach', $user->ID ) ) {
			return $user;
		}
		$key    = 'doctorx_hardening_bp_' . substr( hash_hmac( 'sha256', $user->ID . '|' . $user->user_pass, wp_salt( 'auth' ) ), 0, 32 );
		$cached = get_transient( $key );
		if ( 'y' === $cached || 'n' === $cached ) {
			$leaked = 'y' === $cached;
		} else {
			$leaked = self::leaked( wp_unslash( (string) $password ) ); // As typed: wp_signon() hands it on with slashes added.
			if ( null !== $leaked ) {
				set_transient( $key, $leaked ? 'y' : 'n', HOUR_IN_SECONDS ); // Keyed to the stored password hash: a new password is looked up again.
			}
		}
		if ( true !== $leaked ) {
			return $user;
		}
		$ip    = DoctorX_Hardening_Guard::ip();
		$trust = DoctorX_Hardening_Guard::never_paused( $ip );
		$known = self::seen_before( $user->ID, $ip );
		$lines = array(
			/* translators: %s: a user name */
			sprintf( __( 'Account: %s', 'doctorx-hardening' ), $user->user_login ),
			/* translators: %s: an internet address */
			sprintf( __( 'Address: %s', 'doctorx-hardening' ), $ip ),
			( $trust || $known ) ? __( 'Let in (a trusted address, or one this person used before) and sent to change the password.', 'doctorx-hardening' ) : __( 'Refused, with a link to reset the password.', 'doctorx-hardening' ),
		);
		do_action( 'doctorx_hardening_security_event', 'breach_login', $user->user_login, $lines, 'high' );
		if ( $trust || $known ) {
			update_user_meta( $user->ID, self::META_BREACHED, time() );
			if ( $trust ) {
				/* translators: %s: a user name */
				self::log( sprintf( __( 'Would have blocked: %s signed in with a password from the breach lists, from a trusted or private address. Let in and asked to change it.', 'doctorx-hardening' ), $user->user_login ) );
			}
			return $user;
		}
		/* translators: %s: a user name */
		self::log( sprintf( __( 'Refused: %s signed in with a password from the breach lists, from an address not used before.', 'doctorx-hardening' ), $user->user_login ), 'warning' );
		return new WP_Error(
			'drxh_breached_password',
			wp_kses(
				sprintf(
					/* translators: %s: address of the lost-password form */
					__( 'This password is on public lists of passwords from data breaches, so this sign-in was stopped. <a href="%s">Choose a new password</a> to go on.', 'doctorx-hardening' ),
					esc_url( wp_lostpassword_url() )
				),
				array( 'a' => array( 'href' => array() ) )
			)
		);
	}

	/**
	 * Filter login_redirect: somebody let in with a breached password goes to the password part of their profile.
	 *
	 * @param string           $to      Where WordPress would go.
	 * @param string           $asked   Where the form asked to go.
	 * @param WP_User|WP_Error $user    Who signed in.
	 * @return string
	 */
	public static function to_password_change( $to, $asked = '', $user = null ) {
		if ( $user instanceof WP_User && get_user_meta( $user->ID, self::META_BREACHED, true ) ) {
			return admin_url( 'profile.php#password' );
		}
		return $to;
	}

	/** Until the password is changed, its owner reads why on every dashboard screen. */
	public static function breached_notice() {
		$uid = get_current_user_id();
		if ( ! $uid || ! get_user_meta( $uid, self::META_BREACHED, true ) ) {
			return;
		}
		echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Change your password.', 'doctorx-hardening' ) . '</strong> ' . esc_html__( 'The password you signed in with is on public lists of passwords from data breaches, which attackers try first. You were let in because you signed in from an address you used before, or a trusted one.', 'doctorx-hardening' ) . ' <a href="' . esc_url( admin_url( 'profile.php#password' ) ) . '">' . esc_html__( 'Change it now', 'doctorx-hardening' ) . '</a></p></div>';
	}

	/**
	 * Action profile_update: a new password ends the remembered devices and the breach note.
	 *
	 * @param int     $user_id User.
	 * @param WP_User $old     The account before.
	 */
	public static function password_changed_maybe( $user_id, $old = null ) {
		$now = get_userdata( (int) $user_id );
		if ( $now && $old instanceof WP_User && $old->user_pass !== $now->user_pass ) {
			self::password_set( '', (int) $user_id );
		}
	}

	/**
	 * Action wp_set_password: the same for a reset.
	 *
	 * @param string $pass    The new password (not used).
	 * @param int    $user_id User.
	 */
	public static function password_set( $pass, $user_id = 0 ) {
		if ( (int) $user_id > 0 ) {
			delete_user_meta( (int) $user_id, self::META_BREACHED );
			delete_user_meta( (int) $user_id, self::META_DEVICES );
		}
	}

	/* ------------------------------------------------------------------ reCAPTCHA v3 */

	/** @return bool Both keys are kept and open. */
	public static function recaptcha_ready() {
		return '' !== DoctorX_Hardening_Activity_Vault::get( self::RC_SITE ) && '' !== DoctorX_Hardening_Activity_Vault::get( self::RC_SECRET );
	}

	/**
	 * May this website ask outside services (Have I Been Pwned, Google)? Not when it is set up not to send
	 * (DOCTORX_HARDENING_MAY_CONNECT false, or the filter doctorx_hardening_may_connect: a staging copy or a demonstration), read
	 * the way the rest of the plugin reads it.
	 *
	 * @return bool
	 */
	public static function may_connect() {
		return ! class_exists( 'DoctorX_Hardening_Activity_Forward' ) || DoctorX_Hardening_Activity_Forward::may_send();
	}

	/** @return bool reCAPTCHA can be used here: both keys kept, and the website may ask Google. */
	public static function recaptcha_used() {
		return self::may_connect() && self::recaptcha_ready();
	}

	/** Google's script and the small one that asks it for a token when a form is sent. On the sign-in page only. */
	public static function recaptcha_script() {
		if ( ! self::recaptcha_used() ) {
			return;
		}
		$key = DoctorX_Hardening_Activity_Vault::get( self::RC_SITE );
		wp_enqueue_script( 'drxh-recaptcha', 'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( $key ), array(), '3', true );
		wp_enqueue_script( 'drxh-login-recaptcha', plugins_url( 'assets/login-recaptcha.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array( 'drxh-recaptcha' ), DOCTORX_HARDENING_VERSION, true );
		wp_add_inline_script( 'drxh-login-recaptcha', 'window.drxhRecaptcha = ' . wp_json_encode( array( 'key' => $key, 'field' => self::TOKEN_FIELD ) ) . ';', 'before' );
	}

	/** The empty field the script fills, and this site's mark. */
	public static function token_fields() {
		echo '<input type="hidden" name="' . esc_attr( self::TOKEN_FIELD ) . '" value="">';
		self::nonce_field();
	}

	/**
	 * Google's verdict on the form just sent, once per request.
	 *
	 * @param string $action 'login', 'register' or 'lostpassword'.
	 * @return string 'ok', 'low' (doubtful, or no token), 'failed' (the lookup did not work: let through).
	 */
	public static function verdict( $action ) {
		if ( isset( self::$verdicts[ $action ] ) ) {
			return self::$verdicts[ $action ];
		}
		$ip = DoctorX_Hardening_Guard::ip();
		if ( ! self::on( 'recaptcha' ) || DoctorX_Hardening_Guard::never_paused( $ip ) || ! self::recaptcha_used() ) {
			self::$verdicts[ $action ] = 'ok';
			return 'ok'; // Not asked: switched off, a trusted or private address, a key missing, or a website set up not to send.
		}
		$token = '';
		if ( isset( $_POST[ self::NONCE_FIELD ], $_POST[ self::TOKEN_FIELD ] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST[ self::NONCE_FIELD ] ) ), self::NONCE ) ) {
			$token = sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) );
		}
		$score = null;
		$v     = 'low';
		if ( '' !== $token ) {
			$r = wp_remote_post(
				'https://www.google.com/recaptcha/api/siteverify',
				array(
					'timeout' => 3,
					'body'    => array(
						'secret'   => DoctorX_Hardening_Activity_Vault::get( self::RC_SECRET ),
						'response' => $token,
						'remoteip' => $ip,
					),
				)
			);
			$d = is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ? null : json_decode( (string) wp_remote_retrieve_body( $r ), true );
			if ( ! is_array( $d ) || ! isset( $d['success'] ) ) {
				$v = 'failed';
			} elseif ( empty( $d['success'] ) ) {
				$codes = isset( $d['error-codes'] ) ? (array) $d['error-codes'] : array();
				// The site's own key is wrong: not the visitor's fault, so not doubtful.
				$v = array_intersect( $codes, array( 'missing-input-secret', 'invalid-input-secret', 'bad-request' ) ) ? 'failed' : 'low';
			} elseif ( isset( $d['score'] ) && ( ! isset( $d['action'] ) || $d['action'] === $action ) ) {
				$score = (float) $d['score'];
				$v     = $score >= (float) self::settings()['recaptcha_threshold'] ? 'ok' : 'low';
			}
		}
		if ( 'low' === $v && self::on( 'recaptcha_test' ) ) {
			/* translators: 1: the form, 2: the score, or "no token" */
			self::log( sprintf( __( 'reCAPTCHA test mode: the %1$s form would have been asked for an emailed code (score %2$s).', 'doctorx-hardening' ), $action, null === $score ? __( 'no token', 'doctorx-hardening' ) : (string) $score ), 'info' );
			$v = 'ok';
		} elseif ( 'low' === $v ) {
			/* translators: 1: the form, 2: the score, or "no token" */
			self::log( sprintf( __( 'reCAPTCHA found the %1$s form doubtful (score %2$s).', 'doctorx-hardening' ), $action, null === $score ? __( 'no token', 'doctorx-hardening' ) : (string) $score ), 'info' );
		} elseif ( 'failed' === $v ) {
			/* translators: %s: the form */
			self::log( sprintf( __( 'reCAPTCHA could not be asked about the %s form; it was let through.', 'doctorx-hardening' ), $action ), 'info' );
		}
		self::$verdicts[ $action ] = $v;
		return $v;
	}

	/** @return bool The request is WordPress's own sign-in page (the forms that carry the token). */
	private static function on_login_page() {
		return isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'];
	}

	/**
	 * Filter doctorx_hardening_sign_in_needs_mail_code: a doubtful sign-in on the sign-in page is asked for a code
	 * sent to the account's email address (never just refused).
	 *
	 * @param bool    $ask  So far.
	 * @param WP_User $user Whose password was right.
	 * @return bool
	 */
	public static function needs_mail_code( $ask, $user = null ) {
		if ( $ask || ! ( $user instanceof WP_User ) || ! self::browser_form() || ! self::on_login_page() || ! is_email( $user->user_email ) ) {
			return (bool) $ask;
		}
		return 'low' === self::verdict( 'login' );
	}

	/**
	 * Filter registration_errors: a doubtful registration on the sign-in page is refused with plain words (there is
	 * no account yet to send a code to). A failed lookup lets it through.
	 *
	 * @param WP_Error $errors Errors so far.
	 * @param string   $login  Name.
	 * @param string   $email  Address.
	 * @return WP_Error
	 */
	public static function recaptcha_register( $errors, $login = '', $email = '' ) {
		if ( $errors instanceof WP_Error && self::on_login_page() && 'low' === self::verdict( 'register' ) ) {
			$errors->add( 'drxh_recaptcha', __( 'This registration looked automated, so it was not taken. Reload the page and try again, with JavaScript on. If it happens again, write to the site owner.', 'doctorx-hardening' ) );
		}
		return $errors;
	}

	/**
	 * Action lostpassword_post: a doubtful request is let through (the email it sends is the check) and written down.
	 *
	 * @param WP_Error $errors    Errors so far.
	 * @param mixed    $user_data The account asked about.
	 */
	public static function recaptcha_lost_password( $errors, $user_data = null ) {
		if ( self::on_login_page() ) {
			self::verdict( 'lostpassword' );
		}
	}

	/* ------------------------------------------------------------------ remember this device */

	private static function device_key( $user ) {
		return wp_salt( 'auth' ) . '|drxh-device|' . $user->user_pass;
	}

	/**
	 * The device named by this browser's cookie for this person, when it is genuine, not past its time and still on
	 * their list ('' when not).
	 *
	 * @param WP_User $user Person.
	 * @return string The device's mark.
	 */
	private static function device_from_cookie( $user ) {
		$name = self::COOKIE . (int) $user->ID;
		if ( ! isset( $_COOKIE[ $name ] ) ) {
			return '';
		}
		$parts = explode( '|', sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) );
		if ( 3 !== count( $parts ) || (int) $parts[1] < time() ) {
			return '';
		}
		list( $device, $until, $mac ) = $parts;
		$want = hash_hmac( 'sha256', $user->ID . '|' . $device . '|' . $until, self::device_key( $user ) );
		if ( ! hash_equals( $want, (string) $mac ) ) {
			return '';
		}
		$mark = substr( hash( 'sha256', $device ), 0, 16 );
		$list = self::devices( $user->ID );
		return isset( $list[ $mark ] ) && (int) $list[ $mark ]['until'] >= time() ? $mark : '';
	}

	/** @return array The person's remembered devices: mark => made, until, label. */
	public static function devices( $user_id ) {
		$list = get_user_meta( (int) $user_id, self::META_DEVICES, true );
		return is_array( $list ) ? $list : array();
	}

	/**
	 * Filter doctorx_hardening_two_step_remembered: this browser was remembered after a two-step sign-in. A sign-in
	 * reCAPTCHA finds doubtful is asked for the code all the same.
	 *
	 * @param bool    $skip So far.
	 * @param WP_User $user Whose password was right.
	 * @return bool
	 */
	public static function remembered( $skip, $user = null ) {
		if ( $skip || ! ( $user instanceof WP_User ) || ! self::on( 'remember' ) || '' === self::device_from_cookie( $user ) ) {
			return (bool) $skip;
		}
		if ( self::on( 'recaptcha' ) && self::on_login_page() && 'low' === self::verdict( 'login' ) ) {
			return false;
		}
		return true;
	}

	/** The box on the code page, under the code. */
	public static function device_box() {
		$days = (int) self::settings()['remember_days'];
		/* translators: %d: number of days */
		echo '<p class="forgetmenot"><label for="drxh_device"><input type="checkbox" name="drxh_device" id="drxh_device" value="1"> ' . esc_html( sprintf( _n( 'Remember this device for %d day', 'Remember this device for %d days', $days, 'doctorx-hardening' ), $days ) ) . '</label></p>';
	}

	/** @return string A short name for this browser ("Firefox on Windows"): no address, nothing else. */
	private static function browser_label() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$b  = __( 'A browser', 'doctorx-hardening' );
		foreach ( array( 'Edg/' => 'Edge', 'OPR/' => 'Opera', 'Firefox/' => 'Firefox', 'Chrome/' => 'Chrome', 'Safari/' => 'Safari' ) as $needle => $name ) {
			if ( false !== strpos( $ua, $needle ) ) {
				$b = $name;
				break;
			}
		}
		$os = '';
		foreach ( array( 'iPhone' => 'iPhone', 'iPad' => 'iPad', 'Android' => 'Android', 'Windows' => 'Windows', 'Mac OS X' => 'macOS', 'Linux' => 'Linux' ) as $needle => $name ) {
			if ( false !== strpos( $ua, $needle ) ) {
				$os = $name;
				break;
			}
		}
		/* translators: 1: a browser, 2: a system */
		return '' !== $os ? sprintf( __( '%1$s on %2$s', 'doctorx-hardening' ), $b, $os ) : $b;
	}

	/**
	 * Action doctorx_hardening_two_step_remember_device: the person ticked "Remember this device" and gave the right
	 * code. A cookie keyed to the person and their password, and a line on their list.
	 *
	 * @param WP_User $user Person.
	 */
	public static function remember_device( $user ) {
		if ( ! ( $user instanceof WP_User ) || ! self::on( 'remember' ) ) {
			return;
		}
		$until  = time() + (int) self::settings()['remember_days'] * DAY_IN_SECONDS;
		$device = bin2hex( random_bytes( 16 ) );
		$mac    = hash_hmac( 'sha256', $user->ID . '|' . $device . '|' . $until, self::device_key( $user ) );
		$list   = self::devices( $user->ID );
		foreach ( $list as $k => $d ) {
			if ( (int) $d['until'] < time() ) {
				unset( $list[ $k ] );
			}
		}
		$list[ substr( hash( 'sha256', $device ), 0, 16 ) ] = array( 'made' => time(), 'until' => $until, 'label' => self::browser_label() );
		uasort(
			$list,
			static function ( $a, $b ) {
				return (int) $b['made'] - (int) $a['made'];
			}
		);
		update_user_meta( $user->ID, self::META_DEVICES, array_slice( $list, 0, self::MAX_DEVICES, true ) );
		setcookie(
			self::COOKIE . $user->ID,
			$device . '|' . $until . '|' . $mac,
			array(
				'expires'  => $until,
				'path'     => SITECOOKIEPATH,
				'domain'   => COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * On the profile: the remembered devices and a box to forget them.
	 *
	 * @param WP_User $user Whose profile.
	 */
	public static function devices_part( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$list = array_filter(
			self::devices( $user->ID ),
			static function ( $d ) {
				return (int) $d['until'] >= time();
			}
		);
		if ( ! $list && ! self::on( 'remember' ) ) {
			return;
		}
		echo '<h2 id="drxh-devices">' . esc_html__( 'Remembered devices', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Signed in without a code', 'doctorx-hardening' ) . '</th><td>';
		if ( ! $list ) {
			echo '<p>' . esc_html__( 'None. A device is remembered when "Remember this device" is ticked on the page that asks for the code.', 'doctorx-hardening' ) . '</p></td></tr></table>';
			return;
		}
		echo '<ul>';
		foreach ( $list as $d ) {
			/* translators: 1: a browser, 2: a date, 3: a date */
			echo '<li>' . esc_html( sprintf( __( '%1$s, remembered on %2$s, until %3$s', 'doctorx-hardening' ), (string) $d['label'], wp_date( get_option( 'date_format' ), (int) $d['made'] ), wp_date( get_option( 'date_format' ), (int) $d['until'] ) ) ) . '</li>';
		}
		echo '</ul><label for="drxh_forget_devices"><input type="checkbox" name="drxh_forget_devices" id="drxh_forget_devices" value="1"> ' . esc_html__( 'Forget these devices (the code is asked again on each of them)', 'doctorx-hardening' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'A new password, or "Log Out Everywhere Else", forgets them too.', 'doctorx-hardening' ) . '</p></td></tr></table>';
	}

	/**
	 * The profile was saved with "Forget these devices" ticked.
	 *
	 * @param int $user_id Whose profile.
	 */
	public static function devices_forget_posted( $user_id ) {
		check_admin_referer( 'update-user_' . (int) $user_id );
		if ( ! empty( $_POST['drxh_forget_devices'] ) && current_user_can( 'edit_user', (int) $user_id ) ) {
			delete_user_meta( (int) $user_id, self::META_DEVICES );
		}
	}

	/** "Log Out Everywhere Else" (or "Log out everywhere" for another person) also forgets the remembered devices. */
	public static function signed_out_everywhere() {
		if ( ! isset( $_POST['user_id'] ) || ! check_ajax_referer( 'update-user_' . absint( $_POST['user_id'] ), 'nonce', false ) ) {
			return; // WordPress refuses it itself.
		}
		$uid = absint( $_POST['user_id'] );
		if ( current_user_can( 'edit_user', $uid ) ) {
			delete_user_meta( $uid, self::META_DEVICES );
		}
	}

	/**
	 * Two-step sign-in switched on or off, or new backup codes: remembered devices are forgotten.
	 *
	 * @param int    $user_id Person.
	 * @param string $what    'on', 'off' or 'codes'.
	 */
	public static function two_step_switched( $user_id, $what = '' ) {
		if ( 'codes' !== $what ) {
			delete_user_meta( (int) $user_id, self::META_DEVICES );
		}
	}
}
