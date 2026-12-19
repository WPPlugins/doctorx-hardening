<?php
/**
 * Settings → Hardening → "Sign-in extras and alerts": blocked user names, administrator registration, strong and
 * breached passwords, reCAPTCHA, remembered devices and the security mails. Also the box "Bring over Wordfence's
 * settings" on the Sign-in and server tab (a preview first, then Apply). Every form posts to admin-post.php with its
 * own nonce and needs manage_options.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Login_Admin {

	const TAB = 'signin';

	/** What a person was shown last (a message, the preview lines), kept a few minutes. */
	const HOLD = 'signin_msg';

	public static function init() {
		foreach ( array( 'save', 'keys', 'wf_preview', 'wf_apply' ) as $do ) {
			add_action( 'admin_post_drxh_signin_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
	}

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => DoctorX_Hardening_Admin::SLUG, 'tab' => self::TAB ), $args ), admin_url( 'options-general.php' ) );
	}

	/* ------------------------------------------------------------------ handlers */

	/** @var string The form whose nonce guard() checked in this request. */
	private static $doing = '';

	private static function guard( $do ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_signin_' . $do );
		self::$doing = (string) $do;
	}

	/**
	 * A posted value of the form guard() checked, sanitized as it is read.
	 *
	 * @param string $key     Field name.
	 * @param mixed  $default When it was not posted.
	 * @return mixed
	 */
	private static function post( $key, $default = '' ) {
		if ( '' === self::$doing || ! isset( $_POST[ $key ], $_REQUEST['_wpnonce'] ) || ! current_user_can( 'manage_options' ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_signin_' . self::$doing ) ) {
			return $default;
		}
		return sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) );
	}

	/**
	 * Back to a screen with a message (and lines to show under it).
	 *
	 * @param string   $msg   The message.
	 * @param string   $state success, warning, error or info.
	 * @param string   $to    The screen: this tab, or 'guard' for the Sign-in and server tab.
	 * @param string[] $lines Lines to show (never a secret).
	 */
	private static function back( $msg, $state = 'success', $to = self::TAB, array $lines = array() ) {
		DoctorX_Hardening_Hold::put_for(
			get_current_user_id(),
			self::HOLD,
			array(
				'msg'   => (string) $msg,
				'state' => (string) $state,
				'lines' => array_map( 'strval', $lines ),
				'to'    => (string) $to,
			),
			15 * MINUTE_IN_SECONDS
		);
		$url = self::TAB === $to ? self::url() . '#drx-s-msg' : DoctorX_Hardening_Guard_Admin::url() . '#drx-wf-import';
		wp_safe_redirect( $url );
		exit;
	}

	public static function do_save() {
		self::guard( 'save' );
		$x = array();
		foreach ( array( 'blocked_names_on', 'block_admin_reg', 'strong_pw', 'breach_pw', 'recaptcha', 'recaptcha_test', 'remember' ) as $k ) {
			$x[ $k ] = '' !== (string) self::post( $k ) ? 1 : 0;
		}
		$x['blocked_names']       = (string) self::post( 'blocked_names' );
		$x['strong_who']          = 'all' === self::post( 'strong_who' ) ? 'all' : 'pubs';
		$x['breach_who']          = 'pubs' === self::post( 'breach_who' ) ? 'pubs' : 'admins';
		$x['recaptcha_threshold'] = (float) self::post( 'recaptcha_threshold', 0.5 );
		$x['remember_days']       = (int) self::post( 'remember_days', 30 );
		DoctorX_Hardening_Login_Extras::save( $x );

		$n = array();
		foreach ( array_keys( DoctorX_Hardening_Notify::kinds() ) as $k ) {
			$n[ $k ] = '' !== (string) self::post( 'n_' . $k ) ? 1 : 0;
		}
		$n['admin_login_new'] = '' !== (string) self::post( 'n_admin_login_new' ) ? 1 : 0;
		$n['to']              = (string) self::post( 'n_to' );
		$n['scan_level']      = sanitize_key( (string) self::post( 'n_scan_level', 'high' ) );
		$n['other_level']     = sanitize_key( (string) self::post( 'n_other_level', 'high' ) );
		$n['per_hour']        = (int) self::post( 'n_per_hour', 10 );
		DoctorX_Hardening_Notify::save( $n );

		$warn = '';
		if ( ! empty( $x['recaptcha'] ) && ! DoctorX_Hardening_Login_Extras::recaptcha_ready() ) {
			$warn = __( 'reCAPTCHA is ticked but its keys are not in place yet, so nobody is asked for it until they are.', 'doctorx-hardening' );
		}
		self::back( '' !== $warn ? __( 'Saved.', 'doctorx-hardening' ) . ' ' . $warn : __( 'Saved.', 'doctorx-hardening' ), '' !== $warn ? 'warning' : 'success' );
	}

	/** The reCAPTCHA keys: stored sealed and never shown again. An empty field keeps what is there. */
	public static function do_keys() {
		self::guard( 'keys' );
		if ( '' !== (string) self::post( 'rc_remove' ) ) {
			DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SITE, '' );
			DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SECRET, '' );
			self::back( __( 'Both reCAPTCHA keys were removed. Nobody is asked for reCAPTCHA now.', 'doctorx-hardening' ) );
		}
		$site   = trim( (string) self::post( 'rc_site' ) );
		$secret = trim( (string) self::post( 'rc_secret' ) );
		foreach ( array( $site, $secret ) as $one ) {
			if ( '' !== $one && ! preg_match( '/^[A-Za-z0-9_-]{20,100}$/', $one ) ) {
				self::back( __( 'That does not look like a reCAPTCHA key (letters, digits, dash and underscore only). Nothing was changed.', 'doctorx-hardening' ), 'error' );
			}
		}
		if ( '' !== $site ) {
			DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SITE, $site );
		}
		if ( '' !== $secret ) {
			DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SECRET, $secret );
		}
		unset( $secret );
		self::back( __( 'The reCAPTCHA keys are kept. They are not shown again.', 'doctorx-hardening' ) );
	}

	/** Wordfence's settings: the preview. Nothing is changed. */
	public static function do_wf_preview() {
		self::guard( 'wf_preview' );
		$lines = DoctorX_Hardening_Wordfence_Import::run( 'all', true );
		self::back( __( 'Here is what would be brought over. Nothing has been changed yet.', 'doctorx-hardening' ), 'info', DoctorX_Hardening_Guard_Admin::TAB, array_merge( $lines, array( '__apply__' ) ) );
	}

	/** Wordfence's settings: brought over, after the preview. On a network, by a network administrator. */
	public static function do_wf_apply() {
		self::guard( 'wf_apply' );
		if ( ! DoctorX_Hardening_Guard_Admin::may_reach() ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		$lines = DoctorX_Hardening_Wordfence_Import::run( 'all', false );
		self::back( __( 'Wordfence\'s settings were brought over. Each one can be changed or switched off on these tabs.', 'doctorx-hardening' ), 'success', DoctorX_Hardening_Guard_Admin::TAB, $lines );
	}

	/* ------------------------------------------------------------------ the screens */

	/**
	 * The message held for this person, if it belongs on this screen.
	 *
	 * @param string $screen This tab or the guard tab.
	 * @return array|null
	 */
	private static function message( $screen ) {
		$msg = DoctorX_Hardening_Hold::get_for( get_current_user_id(), self::HOLD );
		if ( ! is_array( $msg ) || ! isset( $msg['to'] ) || $screen !== $msg['to'] ) {
			return null;
		}
		DoctorX_Hardening_Hold::drop_for( get_current_user_id(), self::HOLD );
		return $msg;
	}

	private static function check( $name, $on, $label, $help = '' ) {
		$id = 'drx-s-' . $name;
		echo '<label for="' . esc_attr( $id ) . '"><input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="1" ' . checked( (bool) $on, true, false ) . '> ' . esc_html( $label ) . '</label>';
		if ( '' !== $help ) {
			echo '<p class="description">' . esc_html( $help ) . '</p>';
		}
	}

	private static function select( $name, $value, $label, array $options ) {
		$id = 'drx-s-' . $name;
		echo '<label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label> <select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '">';
		foreach ( $options as $k => $text ) {
			echo '<option value="' . esc_attr( $k ) . '" ' . selected( (string) $value, (string) $k, false ) . '>' . esc_html( $text ) . '</option>';
		}
		echo '</select> ';
	}

	public static function render() {
		$s   = DoctorX_Hardening_Login_Extras::settings();
		$n   = DoctorX_Hardening_Notify::settings();
		$msg = self::message( self::TAB );
		echo '<div id="drx-signin">';
		if ( $msg ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . '" id="drx-s-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p></div>';
		}
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Everything on this page is off until you tick it. Untick a box and save to undo it.', 'doctorx-hardening' ) . ' <a href="' . esc_url( DoctorX_Hardening_Guard_Admin::url() . '#drx-wf-import' ) . '">' . esc_html__( 'Bring over Wordfence\'s settings', 'doctorx-hardening' ) . '</a></p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-s-form">';
		echo '<input type="hidden" name="action" value="drxh_signin_save">';
		wp_nonce_field( 'drxh_signin_save' );

		echo '<h2 id="drx-s-extras">' . esc_html__( 'Sign-in extras', 'doctorx-hardening' ) . '</h2>';
		if ( ! DoctorX_Hardening_Login_Extras::may_connect() ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'This website is set up not to send to outside services (DOCTORX_HARDENING_MAY_CONNECT), so the breach-list check and reCAPTCHA ask nobody here. Nobody is refused or asked for more because of them.', 'doctorx-hardening' ) . '</p></div>';
		}
		echo '<table class="form-table" role="presentation">';
		echo '<tr><th scope="row">' . esc_html__( 'Blocked user names', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'blocked_names_on', $s['blocked_names_on'], __( 'Pause at once an address that tries one of these user names', 'doctorx-hardening' ), __( 'For the time the lockout pauses an address. Never a trusted address or the server\'s own network: those are written to the activity record as "would have blocked". Works while the password-guess lockout on the Sign-in and server tab is on.', 'doctorx-hardening' ) );
		echo '<p><label for="drx-s-blocked_names" class="screen-reader-text">' . esc_html__( 'User names, one per line', 'doctorx-hardening' ) . '</label><textarea id="drx-s-blocked_names" name="blocked_names" rows="4" cols="40" class="code">' . esc_textarea( (string) $s['blocked_names'] ) . '</textarea></p>';
		echo '<p class="description">' . esc_html__( 'One per line, such as admin or test. A real account\'s name here locks that person out too.', 'doctorx-hardening' ) . '</p>';
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Administrators', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'block_admin_reg', $s['block_admin_reg'], __( 'Nobody becomes an administrator by registering', 'doctorx-hardening' ), __( 'A registration as administrator, or with the name "admin", is refused. A role change to administrator made by somebody who is not an administrator is taken back and written to the activity record.', 'doctorx-hardening' ) );
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Strong passwords', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'strong_pw', $s['strong_pw'], __( 'Refuse a weak password', 'doctorx-hardening' ), __( 'On a profile save, a password reset and a registration: at least 12 characters with small and capital letters, a digit and a symbol, not the user name, no runs such as abc or 111. Checked on the server.', 'doctorx-hardening' ) );
		echo '<p>';
		self::select(
			'strong_who',
			$s['strong_who'],
			__( 'For', 'doctorx-hardening' ),
			array(
				'pubs' => __( 'people who can publish, and administrators', 'doctorx-hardening' ),
				'all'  => __( 'everybody', 'doctorx-hardening' ),
			)
		);
		echo '</p></td></tr><tr><th scope="row">' . esc_html__( 'Breached passwords', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'breach_pw', $s['breach_pw'], __( 'Refuse a password that is on the breach lists', 'doctorx-hardening' ), __( 'Checked with the Have I Been Pwned range service: only the first 5 characters of the password\'s SHA-1 fingerprint are sent, never the password. Refused when the password is changed. Somebody who signs in with one is sent to change it. When the service cannot be reached, nobody is stopped.', 'doctorx-hardening' ) );
		echo '<p>';
		self::select(
			'breach_who',
			$s['breach_who'],
			__( 'For', 'doctorx-hardening' ),
			array(
				'admins' => __( 'administrators', 'doctorx-hardening' ),
				'pubs'   => __( 'people who can publish, and administrators', 'doctorx-hardening' ),
			)
		);
		echo '</p></td></tr><tr><th scope="row">' . esc_html__( 'reCAPTCHA', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'recaptcha', $s['recaptcha'], __( 'Score the sign-in, registration and lost-password forms with Google reCAPTCHA v3', 'doctorx-hardening' ), __( 'Nobody is refused for a low score at sign-in: they are asked for a code sent by mail first. A registration with a low score is refused. When Google cannot be reached, the person goes on to the usual sign-in steps.', 'doctorx-hardening' ) );
		echo '<p><label for="drx-s-recaptcha_threshold">' . esc_html__( 'Lowest score let through without a mailed code', 'doctorx-hardening' ) . ' <input type="number" class="small-text" id="drx-s-recaptcha_threshold" name="recaptcha_threshold" value="' . esc_attr( (string) $s['recaptcha_threshold'] ) . '" min="0" max="1" step="0.1"></label></p>';
		self::check( 'recaptcha_test', $s['recaptcha_test'], __( 'Test mode: write the scores to the activity record and ask nobody for more', 'doctorx-hardening' ) );
		$state = DoctorX_Hardening_Login_Extras::recaptcha_ready() ? __( 'Both keys are kept.', 'doctorx-hardening' ) : __( 'The keys are not in place yet (the form below).', 'doctorx-hardening' );
		echo '<p class="description">' . esc_html( $state ) . '</p>';
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Remember this device', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'remember', $s['remember'], __( 'After a two-step sign-in, offer to remember the device', 'doctorx-hardening' ), __( 'A remembered device is not asked for a code again until the days are up. Each person sees their devices on their profile and can forget them. A password change, "Log Out Everywhere Else" or switching two-step sign-in off forgets them all.', 'doctorx-hardening' ) );
		echo '<p><label for="drx-s-remember_days">' . esc_html__( 'Days', 'doctorx-hardening' ) . ' <input type="number" class="small-text" id="drx-s-remember_days" name="remember_days" value="' . esc_attr( (string) $s['remember_days'] ) . '" min="1" max="365"></label></p>';
		echo '</td></tr></table>';

		echo '<h2 id="drx-s-mails">' . esc_html__( 'Security mails', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation">';
		echo '<tr><th scope="row"><label for="drx-s-n_to">' . esc_html__( 'Send to', 'doctorx-hardening' ) . '</label></th><td><input type="text" class="regular-text" id="drx-s-n_to" name="n_to" value="' . esc_attr( (string) $n['to'] ) . '" placeholder="' . esc_attr( (string) get_option( 'admin_email' ) ) . '">';
		echo '<p class="description">' . esc_html__( 'One or more addresses, separated by commas. Empty: the site\'s administration address.', 'doctorx-hardening' ) . '</p></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Mail me when', 'doctorx-hardening' ) . '</th><td>';
		foreach ( DoctorX_Hardening_Notify::kinds() as $k => $label ) {
			self::check( 'n_' . $k, $n[ $k ], $label );
			echo '<br>';
			if ( 'admin_login' === $k ) {
				echo '<span style="display:inline-block;margin-left:1.6em">';
				self::check( 'n_admin_login_new', $n['admin_login_new'], __( 'only from a new device or address', 'doctorx-hardening' ) );
				echo '</span><br>';
			}
			if ( 'scan' === $k || 'other' === $k ) {
				echo '<span style="display:inline-block;margin-left:1.6em">';
				self::select(
					'n_' . $k . '_level',
					$n[ $k . '_level' ],
					__( 'From level', 'doctorx-hardening' ),
					array(
						'low'      => __( 'low', 'doctorx-hardening' ),
						'medium'   => __( 'medium', 'doctorx-hardening' ),
						'high'     => __( 'high', 'doctorx-hardening' ),
						'critical' => __( 'critical', 'doctorx-hardening' ),
					)
				);
				echo '</span><br>';
			}
		}
		echo '<p><label for="drx-s-n_per_hour">' . esc_html__( 'At most this many mails an hour', 'doctorx-hardening' ) . ' <input type="number" class="small-text" id="drx-s-n_per_hour" name="n_per_hour" value="' . esc_attr( (string) $n['per_hour'] ) . '" min="1" max="100"></label></p>';
		echo '<p class="description">' . esc_html__( 'Mails over the limit are held back, and the next mail says how many. The weekly summary goes out on Mondays.', 'doctorx-hardening' ) . '</p>';
		echo '</td></tr></table>';
		submit_button( __( 'Save these settings', 'doctorx-hardening' ) );
		echo '</form>';

		echo '<h2 id="drx-s-keys">' . esc_html__( 'reCAPTCHA keys', 'doctorx-hardening' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-s-keys-form"><input type="hidden" name="action" value="drxh_signin_keys">';
		wp_nonce_field( 'drxh_signin_keys' );
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'A reCAPTCHA v3 site key and secret from Google\'s reCAPTCHA admin console. They are stored sealed and never shown again. Leave a field empty to keep what is there.', 'doctorx-hardening' ) . '</p>';
		foreach ( array(
			'rc_site'   => array( __( 'Site key', 'doctorx-hardening' ), DoctorX_Hardening_Login_Extras::RC_SITE ),
			'rc_secret' => array( __( 'Secret', 'doctorx-hardening' ), DoctorX_Hardening_Login_Extras::RC_SECRET ),
		) as $field => $what ) {
			$kept = 'kept' === DoctorX_Hardening_Activity_Vault::state( $what[1] );
			echo '<p><label for="drx-s-' . esc_attr( $field ) . '">' . esc_html( $what[0] ) . '</label> <input type="password" autocomplete="off" class="regular-text" id="drx-s-' . esc_attr( $field ) . '" name="' . esc_attr( $field ) . '" value="" placeholder="' . esc_attr( $kept ? __( 'A key is kept. Type a new one to replace it.', 'doctorx-hardening' ) : '' ) . '"></p>';
		}
		self::check( 'rc_remove', false, __( 'Remove both keys', 'doctorx-hardening' ) );
		submit_button( __( 'Keep these keys', 'doctorx-hardening' ), 'secondary' );
		echo '</form></div>';
	}

	/**
	 * The box on the Sign-in and server tab: bring over Wordfence's settings, a preview first and then Apply.
	 */
	public static function import_box() {
		$msg = self::message( DoctorX_Hardening_Guard_Admin::TAB );
		echo '<h2 id="drx-wf-import">' . esc_html__( 'Bring over Wordfence\'s settings', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Reads Wordfence\'s sign-in, firewall, scan and alert settings on this site and shows what would change here. Nothing changes until you press Apply after the preview. It only adds and switches on: the trusted list only grows, and nobody who already uses two-step sign-in here has it replaced. Secrets are kept sealed and never shown. Each setting can be switched off again on these tabs.', 'doctorx-hardening' ) . '</p>';
		$apply = false;
		if ( $msg ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . ' inline" id="drx-wf-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p>';
			echo '<pre id="drx-wf-lines" style="white-space:pre-wrap;max-width:900px">';
			foreach ( (array) $msg['lines'] as $line ) {
				if ( '__apply__' === $line ) {
					$apply = true;
					continue;
				}
				echo esc_html( (string) $line ) . "\n";
			}
			echo '</pre></div>';
		}
		if ( $apply && DoctorX_Hardening_Guard_Admin::may_reach() ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-wf-apply"><input type="hidden" name="action" value="drxh_signin_wf_apply">';
			wp_nonce_field( 'drxh_signin_wf_apply' );
			submit_button( __( 'Apply: bring these settings over', 'doctorx-hardening' ), 'primary', 'submit', false );
			echo '</form>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-wf-preview"><input type="hidden" name="action" value="drxh_signin_wf_preview">';
		wp_nonce_field( 'drxh_signin_wf_preview' );
		submit_button( $apply ? __( 'Preview again', 'doctorx-hardening' ) : __( 'Preview what would be brought over', 'doctorx-hardening' ), 'secondary', 'submit', false );
		echo '</form>';
	}
}
