<?php
/**
 * Two-step sign-in on the website itself.
 *
 * The panel: a signed-in client sets up an authenticator app on a page of the website (the shortcode
 * [doctorx_hardening_two_step]). The same keys, backup
 * codes, limits and emails as the dashboard screen: every button goes to DoctorX_Hardening_Two_Step's own handlers.
 *
 * The wall: a person who must use an authenticator app (ticked on their profile, or a chosen role with no mobile
 * number on file, administrators only when ticked) sees the set-up panel on every page of the website until it is
 * set up, and then a code once per sign-in session, also after signing in another way (an emailed code, a link).
 *
 * Both are off until switched on (Settings, Hardening, Sign-in). Off, nothing here is hooked at all.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * The website panel and the wall.
 */
class DoctorX_Hardening_Front_App {

	/** User meta: '1' = this person must use an authenticator app on the website. */
	const META_MUST = '_drxh_app_must';

	/** The mark kept in the sign-in session once a code from the app was right in it. */
	const SESSION = 'drxh_app_ok';

	/** The buttons of the panel ('session' is the wall's own: one code for this sign-in). */
	const DOS = array( 'start', 'cancel', 'confirm', 'codes', 'off', 'session' );

	/** The page the panel's buttons post to and come back to. */
	private static $here = '';

	/** The one-time note and backup codes taken by this page view, by account (see once()). */
	private static $once = array();

	/** Hooks, only for what is switched on. */
	public static function init() {
		$s = DoctorX_Hardening_Guard::settings();
		if ( ( empty( $s['front_panel'] ) && empty( $s['front_wall'] ) ) || ! DoctorX_Hardening::is_on( 'two_step' ) || ! DoctorX_Hardening_Two_Step::available() ) {
			return;
		}
		add_action( 'template_redirect', array( __CLASS__, 'front_post' ), 0 );
		add_filter( 'attach_session_information', array( __CLASS__, 'session_info' ), 10, 2 );
		add_action( 'doctorx_hardening_two_step_switched', array( __CLASS__, 'switched' ), 10, 2 );
		if ( ! empty( $s['front_panel'] ) ) {
			add_shortcode( 'doctorx_hardening_two_step', array( __CLASS__, 'shortcode' ) );
		}
		if ( ! empty( $s['front_wall'] ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'wall' ), 1 );
			add_action( 'show_user_profile', array( __CLASS__, 'profile_box' ), 11 );
			add_action( 'edit_user_profile', array( __CLASS__, 'profile_box' ), 11 );
			add_action( 'edit_user_profile_update', array( __CLASS__, 'profile_save' ) );
			add_action( 'personal_options_update', array( __CLASS__, 'profile_save' ) );
		}
	}

	/* ------------------------------------------------------------------ who must */

	/**
	 * Must this person use an authenticator app on the website? Ticked on their profile (anybody, administrators
	 * too), or one of the chosen roles with no mobile number on file (administrators are not asked by that rule).
	 *
	 * @param WP_User|int $user User.
	 * @return bool
	 */
	public static function must_use( $user ) {
		$user = $user instanceof WP_User ? $user : get_userdata( (int) $user );
		$s    = DoctorX_Hardening_Guard::settings();
		if ( ! $user || ! $user->exists() || empty( $s['front_wall'] ) ) {
			return false;
		}
		if ( '1' === (string) get_user_meta( (int) $user->ID, self::META_MUST, true ) ) {
			return true;
		}
		if ( user_can( $user, 'manage_options' ) || ! array_intersect( (array) $user->roles, (array) $s['nocell_roles'] ) ) {
			return false;
		}
		return ! self::has_mobile( (int) $user->ID );
	}

	/**
	 * Is a mobile number on file for this person? 10 digits, or 11 starting with 1.
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function has_mobile( $user_id ) {
		/**
		 * The user meta keys a mobile number is read from (none to start with: another plugin names its own).
		 *
		 * @param string[] $keys    Meta keys.
		 * @param int      $user_id User.
		 */
		$keys = (array) apply_filters( 'doctorx_hardening_mobile_keys', array(), (int) $user_id );
		$has  = false;
		foreach ( $keys as $key ) {
			$digits = preg_replace( '/[^0-9]+/', '', (string) get_user_meta( (int) $user_id, sanitize_key( (string) $key ), true ) );
			if ( 10 === strlen( (string) $digits ) || ( 11 === strlen( (string) $digits ) && '1' === substr( (string) $digits, 0, 1 ) ) ) {
				$has = true;
				break;
			}
		}
		/**
		 * Is a mobile number on file for this person (another plugin may keep it elsewhere)?
		 *
		 * @param bool $has     What the meta keys say.
		 * @param int  $user_id User.
		 */
		return (bool) apply_filters( 'doctorx_hardening_mobile_on_file', $has, (int) $user_id );
	}

	/* ---------------------------------------------------------------- the session */

	/**
	 * Was a code from the app (or a backup code) right in this sign-in session?
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function session_ok( $user_id ) {
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return false;
		}
		$session = WP_Session_Tokens::get_instance( (int) $user_id )->get( $token );
		return is_array( $session ) && ! empty( $session[ self::SESSION ] );
	}

	/**
	 * Mark this sign-in session: the code was right in it.
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	public static function mark_session( $user_id ) {
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return false;
		}
		$tokens  = WP_Session_Tokens::get_instance( (int) $user_id );
		$session = $tokens->get( $token );
		if ( ! is_array( $session ) ) {
			return false;
		}
		$session[ self::SESSION ] = time();
		$tokens->update( $token, $session );
		return true;
	}

	/**
	 * Filter attach_session_information: a sign-in that passed the code page with the app or a backup code is
	 * marked from its start (an emailed code is not a code from the app).
	 *
	 * @param array $info    Session data.
	 * @param int   $user_id User.
	 * @return array
	 */
	public static function session_info( $info, $user_id = 0 ) {
		$info = is_array( $info ) ? $info : array();
		if ( in_array( DoctorX_Hardening_Two_Step::$passed_by, array( 'app', 'backup' ), true ) ) {
			$info[ self::SESSION ] = time();
		}
		return $info;
	}

	/**
	 * Switching it on proves the app has the key: that sign-in session needs no second code.
	 *
	 * @param int    $user_id Whose.
	 * @param string $what    'on', 'off' or 'codes'.
	 */
	public static function switched( $user_id, $what ) {
		if ( 'on' === $what && (int) $user_id === (int) get_current_user_id() ) {
			self::mark_session( (int) $user_id );
		}
	}

	/* ---------------------------------------------------------------- the buttons */

	/** The address of this page, without the note of an earlier button. */
	private static function here() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$host = wp_parse_url( home_url( '/' ) );
		$base = ( is_ssl() ? 'https://' : 'http://' ) . ( isset( $host['host'] ) ? $host['host'] : '' ) . ( isset( $host['port'] ) ? ':' . (int) $host['port'] : '' );
		$url  = remove_query_arg( array( 'drx_msg' ), $base . '/' . ltrim( (string) wp_parse_url( $uri, PHP_URL_PATH ), '/' ) . ( '' !== (string) wp_parse_url( $uri, PHP_URL_QUERY ) ? '?' . wp_parse_url( $uri, PHP_URL_QUERY ) : '' ) );
		return wp_validate_redirect( $url, home_url( '/' ) );
	}

	/**
	 * A button of the panel, posted to the page it is on. The nonce of that very button first, then the dashboard
	 * screen's own handler does the work and comes back here.
	 */
	public static function front_post() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( 'POST' !== $method || ! isset( $_POST['drxh_front'], $_POST['drxh_do'] ) || ! is_user_logged_in() ) {
			return;
		}
		// The nonce first: the button it was made for is the one that runs, and the posted name must be that one.
		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		$do    = '';
		foreach ( self::DOS as $one ) {
			if ( wp_verify_nonce( $nonce, 'drxh_2fa_' . $one ) ) {
				$do = $one;
				break;
			}
		}
		if ( '' === $do ) {
			wp_nonce_ays( 'drxh_2fa' ); // The same "link has expired" page as check_admin_referer() gives.
			die();
		}
		if ( sanitize_key( wp_unslash( $_POST['drxh_do'] ) ) !== $do ) {
			return;
		}
		DoctorX_Hardening_Two_Step::$back_to = self::here();
		if ( 'session' === $do ) {
			self::do_session();
		}
		call_user_func( array( 'DoctorX_Hardening_Two_Step', 'do_' . $do ) );
	}

	/** The wall's code: right once, and this sign-in session is let through. */
	private static function do_session() {
		$uid = (int) get_current_user_id();
		if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_2fa_session' ) ) {
			self::go( '' );
		}
		$typed = isset( $_POST['drx_code'] ) && is_string( $_POST['drx_code'] ) ? sanitize_text_field( wp_unslash( $_POST['drx_code'] ) ) : '';
		if ( ! DoctorX_Hardening_Two_Step::is_on( $uid ) ) {
			self::go( '' );
		}
		$by = DoctorX_Hardening_Two_Step::try_code( $uid, $typed, true, 'screen' );
		if ( 'app' === $by || 'backup' === $by ) {
			self::mark_session( $uid );
			self::go( 'passed' );
		}
		self::go( 'locked' === $by ? 'locked' : 'wrong' );
	}

	/**
	 * Back to the page, with a note.
	 *
	 * @param string $msg Note.
	 */
	private static function go( $msg ) {
		if ( '' !== $msg ) {
			// The note waits on the account: an address with a note in it would be read without a nonce.
			DoctorX_Hardening_Hold::put_for( (int) get_current_user_id(), 'front_msg', $msg, 5 * MINUTE_IN_SECONDS );
		}
		wp_safe_redirect( DoctorX_Hardening_Two_Step::$back_to );
		exit;
	}

	/* ------------------------------------------------------------------ the panel */

	/**
	 * Shortcode [doctorx_hardening_two_step].
	 *
	 * @return string
	 */
	public static function shortcode() {
		if ( ! is_user_logged_in() ) {
			return '<p class="drxh-front">' . esc_html__( 'Sign in to set up two-step sign-in for your account.', 'doctorx-hardening' ) . ' <a href="' . esc_url( wp_login_url( self::here() ) ) . '">' . esc_html__( 'Sign in', 'doctorx-hardening' ) . '</a></p>';
		}
		return self::panel( false );
	}

	/**
	 * A form of the panel.
	 *
	 * @param string $do    Button.
	 * @param string $label Its words.
	 * @param string $ask   The code box's label ('' = no box).
	 * @param bool   $main  The main button of the step.
	 * @return string
	 */
	private static function form( $do, $label, $ask = '', $main = false ) {
		$out  = '<form method="post" action="' . esc_url( self::$here ) . '" class="drxh-front-form" autocomplete="off">';
		$out .= '<input type="hidden" name="drxh_front" value="1"><input type="hidden" name="drxh_do" value="' . esc_attr( $do ) . '">';
		$out .= wp_nonce_field( 'drxh_2fa_' . $do, '_wpnonce', true, false );
		if ( '' !== $ask ) {
			$id   = 'drxh-front-code-' . $do;
			$out .= '<p><label for="' . esc_attr( $id ) . '">' . esc_html( $ask ) . '</label><br><input type="text" name="drx_code" id="' . esc_attr( $id ) . '" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:14em;width:100%"></p>';
		}
		$out .= '<p><button type="submit"' . ( $main ? ' class="button button-primary"' : ' class="button"' ) . '>' . esc_html( $label ) . '</button></p></form>';
		return $out;
	}

	/**
	 * The note and the new backup codes, each shown once. They are taken by the first panel of a page the person
	 * opens, and a second panel on that page (a theme or plugin that runs the content twice) shows them too. A panel
	 * nobody looks at (a REST answer such as the block editor's, a feed, an embed, a background request) leaves them
	 * waiting for the page the person opens.
	 *
	 * @param int $uid The person signed in.
	 * @return array The note's name ('' for none) and the backup codes.
	 */
	private static function once( $uid ) {
		if ( isset( self::$once[ $uid ] ) ) {
			return self::$once[ $uid ];
		}
		$unseen = ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_doing_ajax() || wp_doing_cron() || ( isset( $GLOBALS['wp_query'] ) && ( is_feed() || is_embed() ) );
		if ( $unseen ) {
			return array( '', array() );
		}
		self::$once[ $uid ] = array(
			(string) DoctorX_Hardening_Hold::take_for( $uid, 'front_msg' ),
			DoctorX_Hardening_Two_Step::take_shown_codes( $uid ),
		);
		return self::$once[ $uid ];
	}

	/**
	 * The panel for the signed-in person's own account.
	 *
	 * @param bool $wall Shown by the wall (a code for this sign-in when it is set up).
	 * @return string
	 */
	public static function panel( $wall = false ) {
		$uid  = (int) get_current_user_id();
		$user = wp_get_current_user();
		if ( ! $uid ) {
			return '';
		}
		self::$here = self::here();
		self::scripts();
		// The note after the panel's own redirect (only one of the fixed notes below is shown) and the new backup codes.
		list( $msg, $new ) = self::once( $uid );
		$on      = DoctorX_Hardening_Two_Step::is_on( $uid );
		$stale   = $on && ! DoctorX_Hardening_Two_Step::readable( $uid );
		$pending = ( $on && ! $stale ) ? '' : DoctorX_Hardening_Two_Step::pending_secret( $uid );
		$until   = DoctorX_Hardening_Two_Step::lock_until( $uid );
		$notes   = array(
			'wrong'  => array( 'error', __( 'That code is not right. The app shows a new one every 30 seconds, and each works once.', 'doctorx-hardening' ) ),
			'locked' => array(
				'error',
				$until > 0
					/* translators: %s: "until 4:31 pm (14 mins from now)" */
					? sprintf( __( 'Too many wrong codes. The codes are locked %s.', 'doctorx-hardening' ), DoctorX_Hardening_Two_Step::until_words( $until ) )
					: __( 'Too many wrong codes, so the codes were locked for a while.', 'doctorx-hardening' ),
			),
			'on'     => array( 'success', __( 'Two-step sign-in is on. Save your backup codes now: they are shown only this once.', 'doctorx-hardening' ) ),
			'codes'  => array( 'success', __( 'New backup codes are below, shown only this once. The old ones no longer work.', 'doctorx-hardening' ) ),
			'off'    => array( 'success', __( 'Two-step sign-in is off for your account.', 'doctorx-hardening' ) ),
			'passed' => array( 'success', __( 'Thank you. The code was right.', 'doctorx-hardening' ) ),
		);
		$out  = '<section class="drxh-front" id="drxh-two-step" aria-labelledby="drxh-two-step-title" style="max-width:40em">';
		$out .= '<h2 id="drxh-two-step-title">' . esc_html__( 'Two-step sign-in', 'doctorx-hardening' ) . '</h2>';
		$out .= '<div role="status" aria-live="polite">';
		if ( isset( $notes[ $msg ] ) ) {
			$out .= '<p class="drxh-note drxh-note-' . esc_attr( $notes[ $msg ][0] ) . '" style="padding:.5em .75em;border-left:4px solid ' . ( 'error' === $notes[ $msg ][0] ? '#b32d2e' : '#00703c' ) . ';background:#fff;color:#1e1e1e">' . esc_html( $notes[ $msg ][1] ) . '</p>';
		}
		$out .= '</div>';
		if ( $new ) {
			$out .= '<div id="drxh-backup-codes"><h3>' . esc_html__( 'Your backup codes', 'doctorx-hardening' ) . '</h3><p>' . esc_html__( 'Each code signs you in once when you do not have your phone. Keep them away from your phone. They are not shown again.', 'doctorx-hardening' ) . '</p>';
			$out .= '<pre style="font-size:16px;line-height:1.7;white-space:pre-wrap">' . esc_html( implode( "\n", $new ) ) . '</pre>';
			$out .= '<p><button type="button" class="button" data-drxh-print="1">' . esc_html__( 'Print this page', 'doctorx-hardening' ) . '</button></p>';
			if ( $wall && $on && ! $stale && self::session_ok( $uid ) ) {
				// Shown on the wall: the codes were its last step, the page asked for comes next.
				$out .= '<p><a class="button button-primary" href="' . esc_url( self::$here ) . '">' . esc_html__( 'I have saved my codes. Go on', 'doctorx-hardening' ) . '</a></p>';
			}
			$out .= '</div>';
		}
		if ( $on && ! $stale ) {
			if ( $wall && ! self::session_ok( $uid ) ) {
				$out .= '<p>' . esc_html__( 'To go on, type the code your authenticator app shows now. It is asked once each time you sign in.', 'doctorx-hardening' ) . '</p>';
				$out .= self::form( 'session', __( 'Go on', 'doctorx-hardening' ), __( 'A code from your app, or a backup code', 'doctorx-hardening' ), true );
				return $out . '</section>';
			}
			/* translators: 1: date, 2: number of backup codes */
			$out .= '<p>' . esc_html( sprintf( _n( 'It is on for your account, since %1$s. You have %2$d backup code left.', 'It is on for your account, since %1$s. You have %2$d backup codes left.', DoctorX_Hardening_Two_Step::codes_left( $uid ), 'doctorx-hardening' ), wp_date( (string) get_option( 'date_format' ), (int) get_user_meta( $uid, DoctorX_Hardening_Two_Step::META_ON, true ) ), DoctorX_Hardening_Two_Step::codes_left( $uid ) ) ) . '</p>';
			$out .= '<h3>' . esc_html__( 'Make new backup codes', 'doctorx-hardening' ) . '</h3>';
			$out .= self::form( 'codes', __( 'Make new backup codes', 'doctorx-hardening' ), __( 'The six-digit code your app shows now', 'doctorx-hardening' ) );
			$out .= '<h3>' . esc_html__( 'Switch it off', 'doctorx-hardening' ) . '</h3>';
			if ( self::must_use( $user ) ) {
				$out .= '<p>' . esc_html__( 'Your account needs it on this website. Switched off, it is asked again at the next page.', 'doctorx-hardening' ) . '</p>';
			}
			$out .= self::form( 'off', __( 'Switch two-step sign-in off', 'doctorx-hardening' ), DoctorX_Hardening_Two_Step::bypassed() ? '' : __( 'A code from your app, or a backup code', 'doctorx-hardening' ) );
		} elseif ( '' !== $pending ) {
			$out .= '<ol><li>' . esc_html__( 'Open an authenticator app on your phone. Any app that makes six-digit sign-in codes will do.', 'doctorx-hardening' ) . '</li>';
			$out .= '<li>' . esc_html__( 'In the app, add an account and scan this code:', 'doctorx-hardening' );
			$out .= '<div id="drx-qr" data-label="' . esc_attr__( 'Code picture for your authenticator app', 'doctorx-hardening' ) . '" data-uri="' . esc_attr( DoctorX_Hardening_TOTP::uri( $pending, $user->user_login, wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) ) ) . '" style="margin:10px 0;min-height:40px;max-width:260px;background:#fff"></div>';
			$out .= esc_html__( 'Or type this key into the app by hand (choose "time-based"):', 'doctorx-hardening' ) . ' <code style="font-size:15px;user-select:all;word-break:break-all">' . esc_html( trim( chunk_split( $pending, 4, ' ' ) ) ) . '</code></li>';
			$out .= '<li>' . esc_html__( 'Type the six-digit code the app now shows, to prove it works:', 'doctorx-hardening' ) . self::form( 'confirm', __( 'Switch two-step sign-in on', 'doctorx-hardening' ), __( 'The six-digit code your app shows now', 'doctorx-hardening' ), true ) . '</li></ol>';
			$out .= '<p>' . esc_html__( 'The code picture is drawn by your own browser. The key is sent nowhere. Nothing changes for your account until step 3 succeeds.', 'doctorx-hardening' ) . '</p>';
			$out .= self::form( 'cancel', __( 'Cancel', 'doctorx-hardening' ) );
		} elseif ( $stale ) {
			$out .= '<p>' . esc_html__( 'The codes from your authenticator app can no longer be checked on this website. Set it up again: you get a new key to scan and new backup codes.', 'doctorx-hardening' ) . '</p>';
			$out .= self::form( 'start', __( 'Set up two-step sign-in again', 'doctorx-hardening' ), '', true );
		} else {
			$out .= '<p>' . ( $wall ? esc_html__( 'Your account needs two-step sign-in on this website. Set it up to go on: it takes about two minutes and a phone with an authenticator app.', 'doctorx-hardening' ) : esc_html__( 'Signing in can take your password and a six-digit code that only your phone shows. You need a phone with an authenticator app. Setting up takes about two minutes, and you get ten backup codes.', 'doctorx-hardening' ) ) . '</p>';
			$out .= self::form( 'start', __( 'Set up two-step sign-in', 'doctorx-hardening' ), '', true );
		}
		return $out . '</section>';
	}

	/** The code picture is drawn in the browser by the script that ships with the plugin. */
	private static function scripts() {
		wp_enqueue_script( 'drxh-qrcode', plugins_url( 'assets/vendor/qrcode-generator.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), '1.4.4', true );
		wp_enqueue_script( 'drxh-two-step', plugins_url( 'assets/two-step.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array( 'drxh-qrcode' ), DOCTORX_HARDENING_VERSION, true );
	}

	/* ------------------------------------------------------------------- the wall */

	/**
	 * Is this page held by the wall for the person signed in? Not the dashboard, background calls, signed-out
	 * visitors, a person whose code was right in this sign-in session, or a staff member looking at the site as
	 * a client.
	 *
	 * @return bool
	 */
	public static function walled() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || is_robots() || is_feed() || ! is_user_logged_in() ) {
			return false;
		}
		if ( ! DoctorX_Hardening_Two_Step::available() || DoctorX_Hardening_Two_Step::bypassed() ) {
			return false;
		}
		$user = wp_get_current_user();
		if ( ! self::must_use( $user ) ) {
			return false;
		}
		$uid = (int) $user->ID;
		if ( DoctorX_Hardening_Two_Step::is_on( $uid ) && DoctorX_Hardening_Two_Step::readable( $uid ) && self::session_ok( $uid ) && ! self::codes_wait( $uid ) ) {
			return false;
		}
		/**
		 * Let this page through the wall (a staff member's "see the site as this client" view, for one).
		 *
		 * @param bool    $skip Let it through.
		 * @param WP_User $user The person signed in.
		 */
		if ( apply_filters( 'doctorx_hardening_wall_skip', false, $user ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Backup codes made a moment ago wait to be seen. Switching on lets this sign-in through the wall, and on a site
	 * with no panel on any page the wall is the only place they can be shown: it stays up until they are.
	 *
	 * @param int $uid The person signed in.
	 */
	private static function codes_wait( $uid ) {
		return null !== DoctorX_Hardening_Hold::get_for( (int) $uid, 'show' );
	}

	/**
	 * Every page of the website, for a person who must use an authenticator app: the set-up panel until it is set
	 * up, then a code once per sign-in session.
	 */
	public static function wall() {
		if ( ! self::walled() ) {
			return;
		}
		nocache_headers();
		status_header( 200 );
		self::page();
		exit;
	}

	/** The page the wall shows in place of the website's own. */
	public static function page() {
		$panel = self::panel( true );
		echo '<!DOCTYPE html><html ';
		language_attributes();
		echo '><head><meta charset="' . esc_attr( get_bloginfo( 'charset' ) ) . '"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">';
		echo '<title>' . esc_html__( 'Two-step sign-in', 'doctorx-hardening' ) . '</title>';
		wp_register_style( 'drxh-front-wall', false, array(), DOCTORX_HARDENING_VERSION );
		wp_add_inline_style( 'drxh-front-wall', 'body{margin:0;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f6f7f7;color:#1e1e1e}main{max-width:40em;margin:2em auto;padding:1em;background:#fff;box-sizing:border-box}input[type=text]{font-size:18px;padding:.4em;box-sizing:border-box}button{font-size:16px;padding:.5em 1em;min-height:44px;cursor:pointer}a{color:#0a4b78}pre{overflow-wrap:anywhere}' );
		wp_print_styles( array( 'drxh-front-wall' ) );
		echo '</head><body><main>';
		echo wp_kses( $panel, self::allowed_html() );
		echo '<p><a href="' . esc_url( wp_logout_url( home_url( '/' ) ) ) . '">' . esc_html__( 'Sign out', 'doctorx-hardening' ) . '</a></p></main>';
		wp_print_scripts( array( 'drxh-two-step' ) );
		echo '</body></html>';
	}

	/**
	 * The tags and attributes the panel is built with (the wall prints it through wp_kses).
	 *
	 * @return array
	 */
	public static function allowed_html() {
		$common = array(
			'id'               => true,
			'class'            => true,
			'style'            => true,
			'role'             => true,
			'aria-live'        => true,
			'aria-labelledby'  => true,
			'aria-describedby' => true,
		);
		$tags   = array();
		foreach ( array( 'section', 'div', 'p', 'h2', 'h3', 'ol', 'li', 'pre', 'code', 'strong' ) as $tag ) {
			$tags[ $tag ] = $common;
		}
		$tags['div']   += array(
			'data-label' => true,
			'data-uri'   => true,
		);
		$tags['form']   = $common + array(
			'method'       => true,
			'action'       => true,
			'autocomplete' => true,
		);
		$tags['input']  = $common + array(
			'type'         => true,
			'name'         => true,
			'value'        => true,
			'inputmode'    => true,
			'autocomplete' => true,
			'spellcheck'   => true,
			'required'     => true,
		);
		$tags['label']  = $common + array( 'for' => true );
		$tags['button'] = $common + array(
			'type'            => true,
			'data-drxh-print' => true,
		);
		$tags['a']      = $common + array( 'href' => true );
		return $tags;
	}

	/* ------------------------------------------------------------- the profile tick */

	/**
	 * On a profile: "Must use an authenticator app on the website", for whoever may change other accounts.
	 *
	 * @param WP_User $user The account on the screen.
	 */
	public static function profile_box( $user ) {
		if ( ! ( $user instanceof WP_User ) || ! current_user_can( 'edit_users' ) || ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		wp_nonce_field( 'drxh_app_must_' . $user->ID, 'drxh_app_must_nonce' );
		echo '<h2 id="drxh-app-must">' . esc_html__( 'Two-step sign-in on the website', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Required', 'doctorx-hardening' ) . '</th><td>';
		echo '<label for="drxh-app-must-box"><input type="checkbox" id="drxh-app-must-box" name="drxh_app_must" value="1" ' . checked( '1', (string) get_user_meta( $user->ID, self::META_MUST, true ), false ) . '> ' . esc_html__( 'Must use an authenticator app on the website', 'doctorx-hardening' ) . '</label>';
		echo '<p class="description">' . esc_html( self::must_use( $user ) ? __( 'Asked now: every page of the website asks for it until it is set up, then a code once per sign-in.', 'doctorx-hardening' ) : __( 'Not asked now.', 'doctorx-hardening' ) ) . '</p></td></tr></table>';
	}

	/**
	 * Save the tick, with the box's own nonce and only by whoever may change this account.
	 *
	 * @param int $user_id The account saved.
	 */
	public static function profile_save( $user_id ) {
		$user_id = (int) $user_id;
		if ( ! isset( $_POST['drxh_app_must_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['drxh_app_must_nonce'] ) ), 'drxh_app_must_' . $user_id ) ) {
			return;
		}
		if ( ! current_user_can( 'edit_users' ) || ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}
		if ( ! empty( $_POST['drxh_app_must'] ) ) {
			update_user_meta( $user_id, self::META_MUST, '1' );
		} else {
			delete_user_meta( $user_id, self::META_MUST );
		}
	}
}
