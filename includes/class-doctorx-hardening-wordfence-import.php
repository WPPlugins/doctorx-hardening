<?php
/**
 * Bring over Wordfence's settings: the sign-in part (lockout, blocked names, passwords, two-step sign-in, reCAPTCHA,
 * remembered devices, alert mails). The firewall and scan parts have their own import_wordfence(); run() calls each
 * by name when it is in this build.
 *
 * Wordfence's values are read when the import runs: through Wordfence itself while it is active, otherwise from its
 * tables ({prefix}wfconfig, {prefix}wfls_settings, {prefix}wfls_2fa_secrets). A missing or half-present table gives a
 * line saying so, never an error. Secrets (the reCAPTCHA secret, authenticator secrets, recovery codes) are stored
 * sealed the way this plugin keeps secrets and are never printed, logged or mailed. Wordfence's shared hash and
 * symmetric secrets are never read. The import only adds and switches on: nothing already set here is switched off,
 * and nobody who already uses two-step sign-in here has it replaced.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

class DoctorX_Hardening_Wordfence_Import {

	/** Object cache group of the rows read in one run. */
	const GROUP = 'doctorx_hardening_wf_import';

	/** The parts and the class that brings each over. */
	const PARTS = array(
		'login'    => 'DoctorX_Hardening_Wordfence_Import',
		'firewall' => 'DoctorX_Hardening_Firewall_Import',
		'scan'     => 'DoctorX_Hardening_Scan',
	);

	/** Wordfence's sign-in settings this part reads (wfconfig). */
	const WF_KEYS = array(
		'loginSecurityEnabled',
		'loginSec_maxFailures',
		'loginSec_countFailMins',
		'loginSec_lockoutMins',
		'loginSec_lockInvalidUsers',
		'loginSec_userBlacklist',
		'loginSec_maskLoginErrors',
		'loginSec_blockAdminReg',
		'loginSec_disableAuthorScan',
		'loginSec_disableApplicationPasswords',
		'loginSec_disableOEmbedAuthor',
		'loginSec_strongPasswds_enabled',
		'loginSec_strongPasswds',
		'loginSec_breachPasswds_enabled',
		'loginSec_breachPasswds',
		'whitelisted',
		'alertEmails',
		'alertOn_adminLogin',
		'alertOn_firstAdminLoginOnly',
		'alertOn_nonAdminLogin',
		'alertOn_breachLogin',
		'alertOn_loginLockout',
		'alertOn_lostPasswdForm',
		'alertOn_scanIssues',
		'alertOn_severityLevel',
		'alertOn_wafDeactivated',
		'alertOn_wordfenceDeactivated',
		'alertOn_block',
		'alertOn_throttle',
		'alertOn_update',
		'alertOn_critical',
		'alertOn_warnings',
		'alert_maxHourly',
		'email_summary_enabled',
		'email_summary_interval',
		'wafAlertOnAttacks',
	);

	/** Wordfence Login Security settings this part reads (wfls_settings). Never its shared secrets. */
	const LS_KEYS = array(
		'enable-2fa',
		'require-2fa.administrator',
		'require-2fa-grace-period-enabled',
		'2fa-user-grace-period',
		'remember-device',
		'remember-device-duration',
		'enable-auth-captcha',
		'recaptcha-test-mode',
		'recaptcha-site-key',
		'recaptcha-secret',
		'recaptcha-threshold',
		'whitelisted',
	);

	/** @var array|null Wordfence's values of this run (forgotten at the start of each run). */
	private static $wf = null;

	/** @var array|null Login Security's values of this run. */
	private static $ls = null;

	/** @var string[] What could not be read, said once in the lines. */
	private static $missing = array();

	/**
	 * Bring over one part, or every part in this build.
	 *
	 * @param string $part    'all', 'login', 'firewall' or 'scan'.
	 * @param bool   $dry_run Only say what would be brought over.
	 * @return string[] Plain lines, with no secret in them.
	 */
	public static function run( $part, $dry_run ) {
		$part  = (string) $part;
		$names = array(
			'login'    => __( 'Sign-in and alerts', 'doctorx-hardening' ),
			'firewall' => __( 'Firewall', 'doctorx-hardening' ),
			'scan'     => __( 'Scan', 'doctorx-hardening' ),
		);
		$lines = array( $dry_run ? __( 'Preview: nothing has been changed. This is what would be brought over from Wordfence.', 'doctorx-hardening' ) : __( 'Brought over from Wordfence:', 'doctorx-hardening' ) );
		$known = self::PARTS;
		$parts = 'all' === $part ? array_keys( $known ) : array( $part );
		foreach ( $parts as $p ) {
			if ( ! isset( $known[ $p ] ) ) {
				/* translators: %s: what was asked for */
				$lines[] = sprintf( __( 'There is no part called "%s". The parts are login, firewall and scan.', 'doctorx-hardening' ), $p );
				continue;
			}
			$lines[] = '';
			$lines[] = $names[ $p ] . ':';
			$class   = $known[ $p ];
			if ( ! class_exists( $class ) || ! method_exists( $class, 'import_wordfence' ) ) {
				$lines[] = __( 'This part is not in this version of DoctorX Hardening, so nothing was brought over for it.', 'doctorx-hardening' );
				continue;
			}
			foreach ( (array) call_user_func( array( $class, 'import_wordfence' ), (bool) $dry_run ) as $line ) {
				$lines[] = (string) $line;
			}
		}
		if ( ! $dry_run ) {
			do_action( 'doctorx_hardening_activity_log', 'Settings brought over from Wordfence ({part})', array( 'part' => $part ), 'info', 'DoctorXSignInGuard' );
		}
		return $lines;
	}

	/**
	 * The sign-in part: lockout, trusted list, blocked names, passwords, two-step sign-in, reCAPTCHA, remembered
	 * devices and the alert mails.
	 *
	 * @param bool $dry_run Only say what would be brought over.
	 * @return string[] Plain lines.
	 */
	public static function import_wordfence( $dry_run ) {
		self::$wf      = null;
		self::$ls      = null;
		self::$missing = array();
		wp_cache_delete( 'rows', self::GROUP );
		$dry_run = (bool) $dry_run;
		$lines   = array();

		$wf = self::wf();
		$ls = self::ls();
		if ( ! $wf && ! $ls ) {
			$lines[] = __( 'No Wordfence settings were found on this site, so nothing was changed.', 'doctorx-hardening' );
			return array_merge( $lines, self::missing_lines() );
		}

		$lines = array_merge(
			$lines,
			self::guard_part( $wf, $ls, $dry_run ),
			self::extras_part( $wf, $ls, $dry_run ),
			self::two_step_part( $ls, $dry_run ),
			self::notify_part( $wf, $dry_run ),
			self::missing_lines()
		);
		if ( ! $dry_run ) {
			DoctorX_Hardening_Guard::forget();
			DoctorX_Hardening_Login_Extras::forget();
			DoctorX_Hardening_Notify::forget();
		}
		return $lines;
	}

	/* ------------------------------------------------------------------ the parts */

	/**
	 * The lockout, the trusted list, error messages, application passwords and author scans.
	 *
	 * @param array $wf      Wordfence's values.
	 * @param array $ls      Login Security's values.
	 * @param bool  $dry_run Only say.
	 * @return string[]
	 */
	private static function guard_part( array $wf, array $ls, $dry_run ) {
		$lines = array();
		$old   = DoctorX_Hardening_Guard::settings();
		$new   = array();

		if ( self::yes( $wf, 'loginSecurityEnabled' ) ) {
			$fails = isset( $wf['loginSec_maxFailures'] ) ? min( 100, max( 2, (int) $wf['loginSec_maxFailures'] ) ) : (int) $old['lock_fails'];
			$mins  = isset( $wf['loginSec_countFailMins'] ) ? max( 1, (int) $wf['loginSec_countFailMins'] ) : 60 * (int) $old['lock_hours'];
			$pause = isset( $wf['loginSec_lockoutMins'] ) ? max( 1, (int) $wf['loginSec_lockoutMins'] ) : 1440 * (int) $old['lock_days'];
			$new['lockout']    = 1;
			$new['lock_fails'] = $fails;
			$new['lock_hours'] = min( 720, max( 1, (int) ceil( $mins / 60 ) ) );
			$new['lock_days']  = min( 365, max( 1, (int) ceil( $pause / 1440 ) ) );
			/* translators: 1: failures, 2: hours, 3: days */
			$lines[] = sprintf( __( 'Password-guess lockout: on, %1$d failures within %2$d hours pause the address for %3$d days.', 'doctorx-hardening' ), $new['lock_fails'], $new['lock_hours'], $new['lock_days'] );
			if ( 0 !== $mins % 60 || 0 !== $pause % 1440 ) {
				/* translators: 1: minutes counted, 2: minutes paused */
				$lines[] = sprintf( __( 'Wordfence counted %1$d minutes and paused for %2$d minutes. Hardening counts in hours and pauses in days, so these were rounded up.', 'doctorx-hardening' ), $mins, $pause );
			}
			if ( 'wordfence' === DoctorX_Hardening_Guard::lockout_state() ) {
				$lines[] = __( 'While Wordfence\'s own lockout is on, Hardening\'s lockout stands aside. It starts when Wordfence is switched off.', 'doctorx-hardening' );
			}
		}
		if ( self::yes( $wf, 'loginSec_lockInvalidUsers' ) ) {
			$new['lock_names'] = 1;
			$lines[]           = __( 'An address that tries a user name that is not an account here is paused at once.', 'doctorx-hardening' );
		}
		if ( self::yes( $wf, 'loginSec_maskLoginErrors' ) ) {
			$new['one_message'] = 1;
			$lines[]            = __( 'A failed sign-in shows one message, whether the name or the password was wrong.', 'doctorx-hardening' );
		}
		if ( self::yes( $wf, 'loginSec_disableApplicationPasswords' ) ) {
			$new['no_app_passwords'] = 1;
			$lines[]                 = __( 'Application passwords: switched off.', 'doctorx-hardening' );
		}
		if ( self::yes( $wf, 'loginSec_disableOEmbedAuthor' ) ) {
			$new['no_embed_author'] = 1;
			$lines[]                = __( 'Author names are left out of embeds.', 'doctorx-hardening' );
		}

		// The trusted list: kept as it is, with Wordfence's allowed addresses added. Nothing is ever taken away.
		$raw   = trim( ( isset( $wf['whitelisted'] ) ? (string) $wf['whitelisted'] : '' ) . ',' . ( isset( $ls['whitelisted'] ) ? (string) $ls['whitelisted'] : '' ), ", \n" );
		$have  = preg_split( '/[\s,]+/', (string) $old['trusted'], -1, PREG_SPLIT_NO_EMPTY );
		$adds  = array();
		$skips = array();
		foreach ( preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			foreach ( self::as_ranges( $item, $skips ) as $range ) {
				if ( ! in_array( $range, $have, true ) && ! in_array( $range, $adds, true ) ) {
					$adds[] = $range;
				}
			}
		}
		if ( $adds ) {
			$new['trusted'] = implode( "\n", array_merge( $have, $adds ) );
			/* translators: 1: how many, 2: the addresses */
			$lines[] = sprintf( _n( 'Trusted list: %1$d address added (%2$s). Nothing on it was taken away.', 'Trusted list: %1$d addresses added (%2$s). Nothing on it was taken away.', count( $adds ), 'doctorx-hardening' ), count( $adds ), implode( ', ', $adds ) );
		} elseif ( '' !== $raw ) {
			$lines[] = __( 'Trusted list: every address Wordfence allows is on it already.', 'doctorx-hardening' );
		}
		if ( $skips ) {
			/* translators: %s: the entries */
			$lines[] = sprintf( __( 'Not added to the trusted list, because they are not addresses or ranges Hardening can read: %s.', 'doctorx-hardening' ), implode( ', ', $skips ) );
		}

		if ( $new && ! $dry_run ) {
			DoctorX_Hardening_Guard::forget();
			DoctorX_Hardening_Guard::save( $new );
			DoctorX_Hardening_Guard::saved( $old, DoctorX_Hardening_Guard::settings() );
			DoctorX_Hardening_Guard::forget();
		}

		// Author scans: the plugin's own switches, on the first tab.
		if ( self::yes( $wf, 'loginSec_disableAuthorScan' ) ) {
			$main = DoctorX_Hardening::settings();
			if ( empty( $main['author_lookups'] ) || empty( $main['hide_users'] ) ) {
				if ( ! $dry_run ) {
					$main['author_lookups'] = 1;
					$main['hide_users']     = 1;
					update_option( DoctorX_Hardening::OPTION, $main );
				}
				$lines[] = __( 'Author scans are stopped and the user list is hidden from visitors.', 'doctorx-hardening' );
			} else {
				$lines[] = __( 'Author scans are stopped already.', 'doctorx-hardening' );
			}
		}
		return $lines;
	}

	/**
	 * Blocked user names, administrator registration, strong and breached passwords, reCAPTCHA and remembered devices.
	 *
	 * @param array $wf      Wordfence's values.
	 * @param array $ls      Login Security's values.
	 * @param bool  $dry_run Only say.
	 * @return string[]
	 */
	private static function extras_part( array $wf, array $ls, $dry_run ) {
		$lines = array();
		$old   = DoctorX_Hardening_Login_Extras::settings();
		$new   = array();

		$names = isset( $wf['loginSec_userBlacklist'] ) ? DoctorX_Hardening_Login_Extras::name_list( (string) $wf['loginSec_userBlacklist'] ) : array();
		if ( $names ) {
			$all                     = array_values( array_unique( array_merge( DoctorX_Hardening_Login_Extras::name_list( (string) $old['blocked_names'] ), $names ) ) );
			$new['blocked_names']    = implode( "\n", $all );
			$new['blocked_names_on'] = 1;
			/* translators: %s: user names */
			$lines[] = sprintf( __( 'Blocked user names: %s. Trying one pauses the address at once.', 'doctorx-hardening' ), implode( ', ', $names ) );
		}
		if ( self::yes( $wf, 'loginSec_blockAdminReg' ) ) {
			$new['block_admin_reg'] = 1;
			$lines[]                = __( 'Nobody becomes an administrator by registering.', 'doctorx-hardening' );
		}
		if ( self::yes( $wf, 'loginSec_strongPasswds_enabled' ) ) {
			$new['strong_pw']  = 1;
			$new['strong_who'] = isset( $wf['loginSec_strongPasswds'] ) && 'all' === $wf['loginSec_strongPasswds'] ? 'all' : 'pubs';
			$lines[]           = 'all' === $new['strong_who'] ? __( 'Strong passwords: required for everybody.', 'doctorx-hardening' ) : __( 'Strong passwords: required for people who can publish.', 'doctorx-hardening' );
		}
		if ( self::yes( $wf, 'loginSec_breachPasswds_enabled' ) ) {
			$new['breach_pw']  = 1;
			$new['breach_who'] = isset( $wf['loginSec_breachPasswds'] ) && 'pubs' === $wf['loginSec_breachPasswds'] ? 'pubs' : 'admins';
			$lines[]           = 'pubs' === $new['breach_who'] ? __( 'Passwords from the breach lists: refused for people who can publish.', 'doctorx-hardening' ) : __( 'Passwords from the breach lists: refused for administrators.', 'doctorx-hardening' );
		}

		// reCAPTCHA: switched on only with both keys. The keys are sealed and never shown.
		$site   = isset( $ls['recaptcha-site-key'] ) ? trim( (string) $ls['recaptcha-site-key'] ) : '';
		$secret = isset( $ls['recaptcha-secret'] ) ? trim( (string) $ls['recaptcha-secret'] ) : '';
		if ( self::yes( $ls, 'enable-auth-captcha' ) ) {
			if ( '' !== $site && '' !== $secret ) {
				$new['recaptcha']           = 1;
				$new['recaptcha_threshold'] = isset( $ls['recaptcha-threshold'] ) ? (float) $ls['recaptcha-threshold'] : 0.5;
				$new['recaptcha_test']      = self::yes( $ls, 'recaptcha-test-mode' ) ? 1 : 0;
				if ( ! $dry_run ) {
					DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SITE, $site );
					DoctorX_Hardening_Activity_Vault::put( DoctorX_Hardening_Login_Extras::RC_SECRET, $secret );
				}
				/* translators: %s: a score such as 0.5 */
				$lines[] = sprintf( __( 'reCAPTCHA v3: on, threshold %s. The site key and the secret are kept sealed and are not shown.', 'doctorx-hardening' ), number_format_i18n( $new['recaptcha_threshold'], 1 ) );
				if ( $new['recaptcha_test'] ) {
					$lines[] = __( 'reCAPTCHA is in test mode: scores are written to the activity record and nobody is asked for more.', 'doctorx-hardening' );
				}
			} else {
				$lines[] = __( 'reCAPTCHA is on in Wordfence but a key is missing there, so it was left off here.', 'doctorx-hardening' );
			}
		}
		unset( $site, $secret );

		if ( self::yes( $ls, 'remember-device' ) ) {
			$seconds              = isset( $ls['remember-device-duration'] ) ? (int) $ls['remember-device-duration'] : 30 * DAY_IN_SECONDS;
			$new['remember']      = 1;
			$new['remember_days'] = min( 365, max( 1, (int) round( $seconds / DAY_IN_SECONDS ) ) );
			/* translators: %d: days */
			$lines[] = sprintf( _n( 'After a two-step sign-in, the device may be remembered for %d day.', 'After a two-step sign-in, the device may be remembered for %d days.', $new['remember_days'], 'doctorx-hardening' ), $new['remember_days'] );
		}

		if ( $new && ! $dry_run ) {
			DoctorX_Hardening_Login_Extras::save( $new );
		}
		return $lines;
	}

	/**
	 * Roles that must use two-step sign-in, their grace time, and each person's authenticator and recovery codes.
	 *
	 * @param array $ls      Login Security's values.
	 * @param bool  $dry_run Only say.
	 * @return string[]
	 */
	private static function two_step_part( array $ls, $dry_run ) {
		$lines = array();
		if ( array_key_exists( 'enable-2fa', $ls ) && ! self::wf_true( $ls['enable-2fa'] ) ) {
			// Wordfence asks nobody for a code while this is off: an old authenticator may be long gone from the phone.
			$lines[] = __( 'Two-step sign-in is switched off in Wordfence, so no authenticator is carried over and no role is made to use it.', 'doctorx-hardening' );
			return $lines;
		}
		$roles = array();
		foreach ( $ls as $key => $value ) {
			// Wordfence keeps the time the rule started (-1 when not required); some sites hold the word "required".
			if ( 0 === strpos( (string) $key, 'required-2fa-role.' ) && ( ( is_numeric( $value ) && (int) $value >= 0 ) || 'required' === strtolower( trim( (string) $value ) ) ) ) {
				$role    = substr( (string) $key, strlen( 'required-2fa-role.' ) );
				$roles[] = 'super-admin' === $role ? 'administrator' : sanitize_key( $role );
			}
		}
		if ( self::yes( $ls, 'require-2fa.administrator' ) ) {
			$roles[] = 'administrator'; // The setting's name before Login Security 1.1.
		}
		$roles = array_values( array_unique( array_filter( $roles ) ) );
		$turn  = false;
		$guard = DoctorX_Hardening_Guard::settings();
		if ( $roles ) {
			$new = array(
				'require_2fa'   => 1,
				'require_roles' => array_values( array_unique( array_merge( (array) $guard['require_roles'], $roles ) ) ),
			);
			if ( empty( $guard['require_2fa'] ) ) {
				$days = 0;
				if ( self::yes( $ls, 'require-2fa-grace-period-enabled' ) ) {
					$days = isset( $ls['2fa-user-grace-period'] ) ? max( 0, (int) $ls['2fa-user-grace-period'] ) : 10;
				}
				$new['require_from'] = $days ? wp_date( 'Y-m-d', time() + $days * DAY_IN_SECONDS ) : '';
			}
			$names = array();
			foreach ( $new['require_roles'] as $role ) {
				$names[] = isset( wp_roles()->roles[ $role ] ) ? translate_user_role( wp_roles()->roles[ $role ]['name'] ) : $role;
			}
			if ( isset( $new['require_from'] ) && '' !== $new['require_from'] ) {
				/* translators: 1: roles, 2: a date */
				$lines[] = sprintf( __( 'Two-step sign-in is required for: %1$s, from %2$s (the grace time Wordfence gives). Until then they are reminded.', 'doctorx-hardening' ), implode( ', ', $names ), $new['require_from'] );
			} else {
				/* translators: %s: roles */
				$lines[] = sprintf( __( 'Two-step sign-in is required for: %s.', 'doctorx-hardening' ), implode( ', ', $names ) );
			}
			if ( ! $dry_run ) {
				DoctorX_Hardening_Guard::forget();
				DoctorX_Hardening_Guard::save( $new );
				DoctorX_Hardening_Guard::saved( $guard, DoctorX_Hardening_Guard::settings() );
				DoctorX_Hardening_Guard::forget();
			}
			$turn = true;
		}

		$rows = self::table_rows( 'wfls_2fa_secrets', array( 'user_id', 'secret', 'recovery', 'mode' ), 'mode', array( 'authenticator' ) );
		if ( null === $rows ) {
			self::$missing[] = 'wfls_2fa_secrets';
		} else {
			foreach ( $rows as $row ) {
				$uid  = (int) $row['user_id'];
				$mode = isset( $row['mode'] ) ? (string) $row['mode'] : 'authenticator';
				if ( '' !== $mode && 'authenticator' !== $mode ) {
					continue;
				}
				$raw   = (string) $row['secret'];
				$codes = '' === (string) $row['recovery'] ? array() : str_split( strtolower( bin2hex( (string) $row['recovery'] ) ), 16 );
				if ( ! get_userdata( $uid ) ) {
					/* translators: %d: a user number */
					$lines[] = sprintf( __( 'user %d: no such account here, skipped.', 'doctorx-hardening' ), $uid );
					continue;
				}
				if ( DoctorX_Hardening_Two_Step::is_on( $uid ) ) {
					/* translators: %d: a user number */
					$lines[] = sprintf( __( 'user %d: uses two-step sign-in here already, left as it is.', 'doctorx-hardening' ), $uid );
					continue;
				}
				if ( strlen( $raw ) < 10 ) {
					/* translators: %d: a user number */
					$lines[] = sprintf( __( 'user %d: the authenticator could not be read, skipped.', 'doctorx-hardening' ), $uid );
					continue;
				}
				$done = $dry_run ? true : DoctorX_Hardening_Two_Step::import_secret( $uid, DoctorX_Hardening_TOTP::base32_encode( $raw ), $codes );
				if ( $dry_run ) {
					/* translators: 1: a user number, 2: how many codes */
					$lines[] = sprintf( _n( 'user %1$d: authenticator and %2$d recovery code would be carried over', 'user %1$d: authenticator and %2$d recovery codes would be carried over', count( $codes ), 'doctorx-hardening' ), $uid, count( $codes ) );
				} elseif ( $done ) {
					/* translators: 1: a user number, 2: how many codes */
					$lines[] = sprintf( _n( 'user %1$d: authenticator and %2$d recovery code carried over', 'user %1$d: authenticator and %2$d recovery codes carried over', count( $codes ), 'doctorx-hardening' ), $uid, count( $codes ) );
				} else {
					/* translators: %d: a user number */
					$lines[] = sprintf( __( 'user %d: not carried over (the account changed while this ran).', 'doctorx-hardening' ), $uid );
				}
				$turn = true;
				unset( $raw, $codes );
			}
		}

		if ( $turn && ! DoctorX_Hardening::is_on( 'two_step' ) ) {
			if ( ! $dry_run ) {
				$main             = DoctorX_Hardening::settings();
				$main['two_step'] = 1;
				update_option( DoctorX_Hardening::OPTION, $main );
			}
			$lines[] = __( 'Two-step sign-in is offered on this site (it was off).', 'doctorx-hardening' );
		}
		return $lines;
	}

	/**
	 * The alert mails: Wordfence's addresses and each alert tick that has a match here.
	 *
	 * @param array $wf      Wordfence's values.
	 * @param bool  $dry_run Only say.
	 * @return string[]
	 */
	private static function notify_part( array $wf, $dry_run ) {
		$lines = array();
		$old   = DoctorX_Hardening_Notify::settings();
		$new   = array();
		$to    = isset( $wf['alertEmails'] ) ? DoctorX_Hardening_Notify::address_list( (string) $wf['alertEmails'] ) : array();
		if ( $to ) {
			$new['to'] = implode( ', ', array_unique( array_merge( DoctorX_Hardening_Notify::address_list( (string) $old['to'] ), $to ) ) );
			/* translators: %d: how many addresses */
			$lines[] = sprintf( _n( 'Security mails go to %d address from Wordfence.', 'Security mails go to %d addresses from Wordfence.', count( $to ), 'doctorx-hardening' ), count( $to ) );
		}
		$map = array(
			'alertOn_adminLogin'           => 'admin_login',
			'alertOn_breachLogin'          => 'breach_login',
			'alertOn_loginLockout'         => 'lockout',
			'alertOn_lostPasswdForm'       => 'lost_password',
			'alertOn_scanIssues'           => 'scan',
			'alertOn_wafDeactivated'       => 'firewall_off',
			'alertOn_wordfenceDeactivated' => 'deactivated',
			'email_summary_enabled'        => 'weekly',
			'wafAlertOnAttacks'            => 'other',
		);
		$kinds = DoctorX_Hardening_Notify::kinds();
		$on    = array();
		foreach ( $map as $wf_key => $ours ) {
			if ( self::yes( $wf, $wf_key ) ) {
				$new[ $ours ] = 1;
				$on[]         = $kinds[ $ours ];
			}
		}
		if ( ! empty( $new['admin_login'] ) && self::yes( $wf, 'alertOn_firstAdminLoginOnly' ) ) {
			$new['admin_login_new'] = 1;
			$on[]                   = __( 'only from a new device or address', 'doctorx-hardening' );
		}
		if ( ! empty( $new['scan'] ) ) {
			$level             = isset( $wf['alertOn_severityLevel'] ) ? (int) $wf['alertOn_severityLevel'] : 25;
			$new['scan_level'] = $level >= 100 ? 'critical' : ( $level >= 75 ? 'high' : ( $level >= 50 ? 'medium' : 'low' ) );
			/* translators: %s: a level such as low */
			$on[] = sprintf( __( 'scan issues from level %s', 'doctorx-hardening' ), $new['scan_level'] );
		}
		if ( ! empty( $new['other'] ) ) {
			$new['other_level'] = 'medium';
		}
		if ( isset( $wf['alert_maxHourly'] ) && '' !== (string) $wf['alert_maxHourly'] ) {
			$new['per_hour'] = (int) $wf['alert_maxHourly'] > 0 ? min( 100, (int) $wf['alert_maxHourly'] ) : 100;
		}
		if ( $on ) {
			/* translators: %s: the alerts */
			$lines[] = sprintf( __( 'Security mails switched on: %s.', 'doctorx-hardening' ), implode( '; ', $on ) );
		}
		if ( isset( $new['per_hour'] ) && ( $on || $to ) ) {
			/* translators: %d: mails */
			$lines[] = sprintf( __( 'At most %d security mails an hour. The next mail says how many were held back.', 'doctorx-hardening' ), $new['per_hour'] );
		}
		if ( ! empty( $new['weekly'] ) && isset( $wf['email_summary_interval'] ) && 'weekly' !== $wf['email_summary_interval'] ) {
			/* translators: %s: how often Wordfence sent its summary */
			$lines[] = sprintf( __( 'Wordfence sent its summary %s. Hardening sends one every Monday.', 'doctorx-hardening' ), sanitize_key( (string) $wf['email_summary_interval'] ) );
		}
		$not = array();
		foreach ( array( 'alertOn_block', 'alertOn_throttle', 'alertOn_update', 'alertOn_nonAdminLogin', 'alertOn_critical', 'alertOn_warnings' ) as $k ) {
			if ( self::yes( $wf, $k ) ) {
				$not[] = $k;
			}
		}
		if ( $not ) {
			/* translators: %s: Wordfence setting names */
			$lines[] = sprintf( __( 'Wordfence alerts with no match here, not brought over: %s.', 'doctorx-hardening' ), implode( ', ', $not ) );
		}
		if ( $new && ! $dry_run ) {
			DoctorX_Hardening_Notify::save( $new );
		}
		return $lines;
	}

	/* ------------------------------------------------------------------ reading Wordfence */

	/** @return array Wordfence's sign-in values: through Wordfence while it runs, else from its table. */
	private static function wf() {
		if ( null !== self::$wf ) {
			return self::$wf;
		}
		self::$wf = array();
		if ( class_exists( 'wfConfig', false ) && method_exists( 'wfConfig', 'get' ) ) {
			foreach ( self::WF_KEYS as $key ) {
				$v = wfConfig::get( $key, null );
				if ( null !== $v && false !== $v ) {
					self::$wf[ $key ] = is_scalar( $v ) ? (string) $v : '';
				}
			}
			return self::$wf;
		}
		$rows = self::table_rows( 'wfconfig', array( 'name', 'val' ), 'name', self::WF_KEYS );
		if ( null === $rows ) {
			$rows = self::table_rows( 'wfConfig', array( 'name', 'val' ), 'name', self::WF_KEYS ); // Tables made before Wordfence 7.
		}
		if ( null === $rows ) {
			self::$missing[] = 'wfconfig';
			return self::$wf;
		}
		foreach ( $rows as $row ) {
			self::$wf[ (string) $row['name'] ] = (string) $row['val'];
		}
		return self::$wf;
	}

	/** @return array Login Security's values: through it while it runs, else from its table. */
	private static function ls() {
		if ( null !== self::$ls ) {
			return self::$ls;
		}
		self::$ls = array();
		$rows     = self::table_rows( 'wfls_settings', array( 'name', 'value' ), 'name', self::LS_KEYS, 'required-2fa-role.' );
		if ( null === $rows ) {
			self::$missing[] = 'wfls_settings';
		} else {
			foreach ( $rows as $row ) {
				self::$ls[ (string) $row['name'] ] = (string) $row['value'];
			}
		}
		if ( class_exists( '\WordfenceLS\Controller_Settings', false ) ) {
			$live = \WordfenceLS\Controller_Settings::shared();
			foreach ( array_keys( self::$ls ) as $key ) {
				$v = $live->get( $key, null );
				if ( null !== $v && is_scalar( $v ) ) {
					self::$ls[ $key ] = (string) $v;
				}
			}
		}
		return self::$ls;
	}

	/**
	 * Rows of one of Wordfence's tables (network prefix), only the columns and names asked for. Kept in the object
	 * cache for this run; a table that is not there gives null. The one read of Wordfence's tables for every part of
	 * the import (the firewall part reads through it too): WordPress has no function for another plugin's tables.
	 *
	 * @param string   $table   Table name without the prefix.
	 * @param string[] $columns Columns.
	 * @param string   $by      Column to pick rows by.
	 * @param string[] $names   Values of $by to read (at least one).
	 * @param string   $prefix  Also read the rows whose $by starts with this ('' for none).
	 * @return array[]|null
	 */
	public static function table_rows( $table, array $columns, $by, array $names, $prefix = '' ) {
		global $wpdb;
		$key = md5( wp_json_encode( func_get_args() ) );
		$all = wp_cache_get( 'rows', self::GROUP );
		$all = is_array( $all ) ? $all : array();
		if ( array_key_exists( $key, $all ) ) {
			return $all[ $key ];
		}
		$like  = '' === $prefix ? '' : $wpdb->esc_like( $prefix ) . '%';
		$quiet = $wpdb->suppress_errors( true );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				'SELECT ' . implode( ', ', array_fill( 0, count( $columns ), '%i' ) ) . ' FROM %i WHERE %i IN (' . implode( ', ', array_fill( 0, count( $names ), '%s' ) ) . ') OR %i LIKE %s',
				array_merge( $columns, array( $wpdb->base_prefix . $table, $by ), $names, array( $by, $like ) )
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $quiet );
		$rows        = '' === (string) $wpdb->last_error && is_array( $rows ) ? $rows : null;
		$all[ $key ] = $rows;
		wp_cache_set( 'rows', $all, self::GROUP, 300 );
		return $rows;
	}

	/* ------------------------------------------------------------------ helpers */

	/**
	 * A Login Security yes or no read the way Wordfence reads it (missing is handled by the caller).
	 *
	 * @param mixed $value The stored value.
	 * @return bool
	 */
	private static function wf_true( $value ) {
		$v = trim( (string) $value );
		if ( is_numeric( $v ) ) {
			return 0.0 !== (float) $v;
		}
		if ( preg_match( '/^(?:f(?:alse)?|no?|off)$/i', $v ) ) {
			return false;
		}
		return '' !== $v;
	}

	/**
	 * Is a Wordfence switch on? Its values are '1', 'true', 'on' or a number above 0.
	 *
	 * @param array  $values Values read.
	 * @param string $key    The setting.
	 * @return bool
	 */
	private static function yes( array $values, $key ) {
		if ( ! isset( $values[ $key ] ) ) {
			return false;
		}
		$v = strtolower( trim( (string) $values[ $key ] ) );
		return in_array( $v, array( '1', 'true', 'on', 'yes' ), true ) || ( is_numeric( $v ) && (float) $v > 0 );
	}

	/**
	 * One entry of Wordfence's allowlist as addresses and ranges Hardening reads: an address, a CIDR range, or a
	 * range in brackets such as 192.0.2.[10-20] turned into CIDR ranges.
	 *
	 * @param string   $item  The entry.
	 * @param string[] $skips Entries that could not be read (added to).
	 * @return string[]
	 */
	public static function as_ranges( $item, array &$skips ) {
		$item = trim( (string) $item );
		if ( '' === $item ) {
			return array();
		}
		if ( false === strpos( $item, '[' ) ) {
			$parts = explode( '/', $item, 2 );
			$max   = false !== strpos( $parts[0], ':' ) ? 128 : 32;
			if ( false !== filter_var( $parts[0], FILTER_VALIDATE_IP ) && ( ! isset( $parts[1] ) || ( 1 === preg_match( '/^\d{1,3}\z/', $parts[1] ) && (int) $parts[1] <= $max ) ) ) {
				return array( strtolower( $item ) );
			}
			$skips[] = $item;
			return array();
		}
		$octets = explode( '.', $item );
		if ( 4 !== count( $octets ) || false !== strpos( $item, ':' ) ) {
			$skips[] = $item;
			return array();
		}
		$lo = array();
		$hi = array();
		$at = -1;
		foreach ( $octets as $i => $o ) {
			if ( preg_match( '/^\[(\d{1,3})-(\d{1,3})\]$/', $o, $m ) && (int) $m[1] <= (int) $m[2] && (int) $m[2] <= 255 ) {
				if ( -1 !== $at ) {
					// A second bracket is a range only when it spans the whole octet: 192.0.[2-3].[0-255].
					if ( '0' !== $m[1] || '255' !== $m[2] ) {
						$skips[] = $item;
						return array();
					}
				} else {
					$at = $i;
				}
				$lo[] = (int) $m[1];
				$hi[] = (int) $m[2];
			} elseif ( 1 === preg_match( '/^\d{1,3}\z/', $o ) && (int) $o <= 255 ) {
				if ( -1 !== $at ) {
					$skips[] = $item; // A plain octet after a bracket: not one range.
					return array();
				}
				$lo[] = (int) $o;
				$hi[] = (int) $o;
			} else {
				$skips[] = $item;
				return array();
			}
		}
		$start = (int) ip2long( implode( '.', $lo ) );
		$end   = (int) ip2long( implode( '.', $hi ) );
		$out   = array();
		while ( $start <= $end && count( $out ) < 64 ) {
			$size = 32;
			while ( $size > 0 ) {
				$block = 1 << ( 33 - $size );
				if ( 0 !== $start % $block || $start + $block - 1 > $end ) {
					break;
				}
				--$size;
			}
			$out[] = long2ip( $start ) . '/' . $size;
			$start += 1 << ( 32 - $size );
		}
		if ( $start <= $end ) {
			$skips[] = $item;
			return array();
		}
		return $out;
	}

	/** @return string[] One line naming the tables that were not there. */
	private static function missing_lines() {
		if ( ! self::$missing ) {
			return array();
		}
		/* translators: %s: table names */
		return array( sprintf( __( 'Not found on this site, so nothing was read from them: %s. Nothing else was changed because of it.', 'doctorx-hardening' ), implode( ', ', array_unique( self::$missing ) ) ) );
	}
}
