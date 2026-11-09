<?php
/**
 * What the activity record listens to. One group of hooks per kind of event, with the event keys and the details
 * Simple History 5.36 stores for the same event (so its events, imported, and ours read alike).
 *
 * Hooked only while the record is on (see DoctorX_Hardening_Activity::init()). Nothing here runs a query on an
 * ordinary page view: every hook is on something being changed, a sign-in, an update check or an admin screen.
 * A failed sign-in is one UPDATE (or one INSERT for the first in the hour) and nothing else: the password is not
 * checked a second time, as Simple History does, to tell a wrong password from an unknown name; WordPress's own
 * error code says which.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Loggers {

	/** @var array Posts as they were before an edit, by id. */
	private static $before_post = array();

	/** @var array Profile changes collected before a user is saved, by id. */
	private static $profile = array();

	/** @var array Plugin and theme versions before an update. */
	private static $versions = array();

	/** @var array Term names before an edit or delete, by term id. */
	private static $terms = array();

	/** @var int[] Posts already recorded as updated in this request. */
	private static $updated = array();

	/** @var int Failed emails recorded one by one in this request. */
	private static $mail_failures = 0;

	/** @var bool An application password failure was recorded in this request. */
	private static $app_fail = false;

	/** The error codes two-step plugins send with wp_login_failed for a wrong code, by plugin. */
	const TWO_FACTOR_CODES = array(
		'drx_two_step_wrong'            => 'doctorx-hardening',
		'drx_two_step_locked'           => 'doctorx-hardening',
		'drx_two_step_needed'           => 'doctorx-hardening',
		'two_factor_invalid'            => 'two-factor',
		'two_factor_too_fast'           => 'two-factor',
		'itsec-two-factor-invalid-code' => 'better-wp-security',
		'wfls_twofactor_failed'         => 'wordfence',
	);

	/** Post types the post logger leaves alone (they have loggers of their own, or are not content). */
	const SKIP_TYPES = array( 'revision', 'nav_menu_item', 'attachment', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_font_face', 'custom_css', 'scheduled-action', 'wp_global_styles', 'wp_template', 'wp_template_part', 'wp_block', 'wp_navigation', 'wp_font_family' );

	public static function init() {
		// Users and sign-ins.
		add_action( 'wp_login', array( __CLASS__, 'login' ), 1, 2 );
		add_action( 'wp_logout', array( __CLASS__, 'logout' ), 10, 1 );
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'app_password_failed' ), 10, 1 );
		add_action( 'user_register', array( __CLASS__, 'user_register' ), 10, 1 );
		add_action( 'delete_user', array( __CLASS__, 'user_delete' ), 10, 2 );
		add_filter( 'wp_pre_insert_user_data', array( __CLASS__, 'profile_collect' ), 10, 4 );
		add_action( 'profile_update', array( __CLASS__, 'profile_commit' ), 50, 1 );
		add_action( 'set_user_role', array( __CLASS__, 'set_role' ), 10, 3 );
		add_action( 'add_user_role', array( __CLASS__, 'cli_role_added' ), 10, 2 );
		add_action( 'remove_user_role', array( __CLASS__, 'cli_role_removed' ), 10, 2 );
		add_filter( 'retrieve_password_message', array( __CLASS__, 'reset_link' ), 10, 4 );
		add_action( 'after_password_reset', array( __CLASS__, 'password_reset' ), 10, 1 );
		add_action( 'wp_ajax_destroy-sessions', array( __CLASS__, 'sessions_destroyed' ), 0 );
		add_action( 'login_form_confirm_admin_email', array( __CLASS__, 'admin_email_confirmed' ) );
		add_action( 'wp_create_application_password', array( __CLASS__, 'app_password_created' ), 10, 2 );
		add_action( 'wp_delete_application_password', array( __CLASS__, 'app_password_revoked' ), 10, 2 );
		add_action( 'admin_page_access_denied', array( __CLASS__, 'page_denied' ) );
		add_action( 'doctorx_hardening_two_step_switched', array( __CLASS__, 'two_step_user' ), 10, 3 );
		add_action( 'doctorx_hardening_two_step_offered', array( __CLASS__, 'two_step_site' ), 10, 1 );

		// Posts, pages and the site editor's entries.
		add_action( 'pre_post_update', array( __CLASS__, 'post_before' ), 10, 1 );
		add_action( 'transition_post_status', array( __CLASS__, 'post_status' ), 10, 3 );
		add_action( 'before_delete_post', array( __CLASS__, 'post_delete' ), 10, 1 );
		add_action( 'update_option_page_on_front', array( __CLASS__, 'front_page' ), 10, 2 );
		add_action( 'update_option_page_for_posts', array( __CLASS__, 'posts_page' ), 10, 2 );

		// Media.
		add_action( 'add_attachment', array( __CLASS__, 'media_added' ) );
		add_action( 'attachment_updated', array( __CLASS__, 'media_updated' ), 10, 3 );
		add_action( 'delete_attachment', array( __CLASS__, 'media_deleted' ) );
		add_filter( 'wp_save_image_editor_file', array( __CLASS__, 'media_image_edited' ), 10, 5 );

		// Plugins, themes, WordPress itself, translations.
		add_filter( 'upgrader_pre_install', array( __CLASS__, 'remember_versions' ), 10, 2 );
		add_action( 'activated_plugin', array( __CLASS__, 'plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( __CLASS__, 'plugin_deactivated' ), 10, 2 );
		add_action( 'delete_plugin', array( __CLASS__, 'plugin_before_delete' ), 10, 1 );
		add_action( 'deleted_plugin', array( __CLASS__, 'plugin_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'upgraded' ), 10, 2 );
		add_filter( 'upgrader_install_package_result', array( __CLASS__, 'install_result' ), 10, 2 );
		add_action( 'switch_theme', array( __CLASS__, 'theme_switched' ), 10, 3 );
		add_action( 'delete_theme', array( __CLASS__, 'theme_before_delete' ), 10, 1 );
		add_action( 'deleted_theme', array( __CLASS__, 'theme_deleted' ), 10, 2 );
		add_action( 'customize_save_after', array( __CLASS__, 'customized' ), 10, 1 );
		add_action( 'update_option_sidebars_widgets', array( __CLASS__, 'widgets_moved' ), 10, 2 );
		add_filter( 'widget_update_callback', array( __CLASS__, 'widget_edited' ), 10, 4 );
		add_action( '_core_updated_successfully', array( __CLASS__, 'core_updated' ), 10, 1 );
		add_action( 'update_option_db_version', array( __CLASS__, 'core_db_updated' ), 10, 2 );
		add_action( 'update_site_option_auto_update_core_major', array( __CLASS__, 'core_major_setting' ), 10, 3 );
		add_action( 'update_option_auto_update_core_major', array( __CLASS__, 'core_major_setting_single' ), 10, 2 );
		// Available updates: read (not changed) when WordPress saves its own update checks. WordPress 6.8 renamed the
		// generic hook (the old name is deprecated there); older versions only have the old one.
		add_action( version_compare( (string) $GLOBALS['wp_version'], '6.8', '>=' ) ? 'set_site_transient' : 'setted_site_transient', array( __CLASS__, 'updates_saved' ), 10, 2 );
		add_action( 'wp_ajax_edit-theme-plugin-file', array( __CLASS__, 'file_edited' ), 0 );

		// Categories, tags and other terms; menus.
		add_action( 'created_term', array( __CLASS__, 'term_created' ), 10, 3 );
		add_action( 'edit_terms', array( __CLASS__, 'term_before_edit' ), 10, 2 );
		add_action( 'edited_term', array( __CLASS__, 'term_edited' ), 10, 3 );
		add_action( 'pre_delete_term', array( __CLASS__, 'term_before_delete' ), 10, 2 );
		add_action( 'delete_term', array( __CLASS__, 'term_deleted' ), 10, 4 );
		add_action( 'wp_create_nav_menu', array( __CLASS__, 'menu_created' ), 10, 2 );
		add_action( 'wp_update_nav_menu', array( __CLASS__, 'menu_edited' ), 10, 2 );
		add_action( 'wp_delete_nav_menu', array( __CLASS__, 'menu_deleted' ), 10, 1 );
		add_action( 'update_option_theme_mods_' . get_option( 'stylesheet' ), array( __CLASS__, 'menu_locations' ), 10, 2 );

		// Settings, roles, Site Health, export, privacy, comments, failed emails.
		add_action( 'updated_option', array( __CLASS__, 'option_updated' ), 10, 3 );
		add_action( 'update_option_' . $GLOBALS['wpdb']->prefix . 'user_roles', array( __CLASS__, 'roles_changed' ), 10, 2 );
		add_filter( 'site_status_test_result', array( __CLASS__, 'site_health' ) );
		add_action( 'export_wp', array( __CLASS__, 'exported' ), 10, 1 );
		add_action( 'update_option_wp_page_for_privacy_policy', array( __CLASS__, 'privacy_page' ), 10, 2 );
		add_action( 'save_post_user_request', array( __CLASS__, 'privacy_request' ), 10, 3 );
		add_action( 'user_request_action_confirmed', array( __CLASS__, 'privacy_confirmed' ), 10, 1 );
		add_action( 'wp_privacy_personal_data_export_file_created', array( __CLASS__, 'privacy_file' ), 10, 5 );
		add_action( 'wp_privacy_personal_data_erased', array( __CLASS__, 'privacy_erased' ), 10, 1 );
		add_action( 'comment_post', array( __CLASS__, 'comment_added' ), 10, 2 );
		add_action( 'transition_comment_status', array( __CLASS__, 'comment_status' ), 10, 3 );
		add_action( 'edit_comment', array( __CLASS__, 'comment_edited' ), 10, 1 );
		add_action( 'delete_comment', array( __CLASS__, 'comment_deleted' ), 10, 2 );
		add_action( 'wp_mail_failed', array( __CLASS__, 'mail_failed' ), 10, 1 );
	}

	/** Shortcut. */
	private static function log( $logger, $key, $level, array $context ) {
		return DoctorX_Hardening_Activity::log( $logger, $key, $level, $context );
	}

	/** A user's identity for the details. */
	private static function user_ctx( $user, $prefix ) {
		return array(
			$prefix . '_id'    => (int) $user->ID,
			$prefix . '_email' => (string) $user->user_email,
			$prefix . '_login' => (string) $user->user_login,
		);
	}

	/** @return string The browser of this request (capped). */
	private static function ua() {
		return ! empty( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? mb_substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 ) : '';
	}

	/** @return string The screen id, when there is one. */
	private static function screen() {
		$s = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		return $s && isset( $s->id ) ? (string) $s->id : '';
	}

	/** @return bool Run from WP-CLI. */
	private static function cli() {
		return defined( 'WP_CLI' ) && WP_CLI;
	}

	/* ------------------------------------------------------------------ users */

	public static function login( $user_login = '', $user = null ) {
		$u = $user instanceof WP_User ? $user : get_user_by( 'login', (string) $user_login );
		if ( ! $u instanceof WP_User ) {
			self::log( 'SimpleUserLogger', 'user_unknown_logged_in', 'warning', array( 'user_login' => (string) $user_login ) );
			return;
		}
		$ctx = array(
			'user_id'                => (int) $u->ID,
			'user_email'             => $u->user_email,
			'user_login'             => $u->user_login,
			'_initiator'             => 'wp_user',
			'_user_id'               => (int) $u->ID,
			'_user_login'            => $u->user_login,
			'_user_email'            => $u->user_email,
			'server_http_user_agent' => self::ua(),
			'_object_type'           => 'user',
			'_object_id'             => (int) $u->ID,
			'_object_name'           => $u->user_login,
		);
		if ( class_exists( 'DoctorX_Hardening_Two_Step', false ) && DoctorX_Hardening::is_on( 'two_step' ) ) {
			$ctx['two_factor_used']   = DoctorX_Hardening_Two_Step::is_on( $u->ID ) ? 1 : 0;
			$ctx['two_factor_plugin'] = 'doctorx-hardening';
		}
		self::log( 'SimpleUserLogger', 'user_logged_in', 'info', $ctx );
	}

	public static function logout( $user_id = 0 ) {
		$u   = get_userdata( (int) $user_id );
		$ctx = array();
		if ( $u ) {
			$ctx = array(
				'_initiator'   => 'wp_user',
				'_user_id'     => (int) $u->ID,
				'_user_login'  => $u->user_login,
				'_user_email'  => $u->user_email,
				'_object_type' => 'user',
				'_object_id'   => (int) $u->ID,
			);
		}
		self::log( 'SimpleUserLogger', 'user_logged_out', 'info', $ctx );
	}

	/**
	 * A sign-in failed. WordPress says why: a wrong password for a real account, a name or email nobody has,
	 * or a wrong second-step code.
	 *
	 * @param string        $username What was typed.
	 * @param WP_Error|null $error    Why.
	 */
	public static function login_failed( $username, $error = null ) {
		$username = mb_substr( trim( (string) $username ), 0, 200 );
		$code     = is_wp_error( $error ) ? (string) $error->get_error_code() : '';
		if ( '' === $username || in_array( $code, array( 'empty_username', 'empty_password', 'application_passwords_disabled', 'application_passwords_disabled_for_user' ), true ) ) {
			return;
		}
		$base = array(
			'_initiator'             => 'web_user',
			'server_http_user_agent' => self::ua(),
			'_group'                 => 'failed_user_login',
		);
		if ( isset( self::TWO_FACTOR_CODES[ $code ] ) ) {
			if ( is_user_logged_in() ) {
				return; // Somebody signed in confirming a code again: not a sign-in.
			}
			$u = get_user_by( 'login', $username );
			if ( ! $u && is_email( $username ) ) {
				$u = get_user_by( 'email', $username );
			}
			if ( ! $u ) {
				return;
			}
			self::log(
				'SimpleUserLogger',
				'user_two_factor_login_failed',
				'warning',
				$base + array(
					'login_id'          => (int) $u->ID,
					'login_email'       => $u->user_email,
					'login'             => $u->user_login,
					'two_factor_used'   => 1,
					'two_factor_plugin' => self::TWO_FACTOR_CODES[ $code ],
					'two_factor_error'  => $code,
					'_name'             => $u->user_login,
					'_object_type'      => 'user',
					'_object_id'        => (int) $u->ID,
					'_object_name'      => $u->user_login,
				)
			);
			return;
		}
		if ( in_array( $code, array( 'invalid_username', 'invalid_email' ), true ) ) {
			self::log(
				'SimpleUserLogger',
				'user_unknown_login_failed',
				'warning',
				$base + array(
					'failed_username' => $username,
					'_name'           => $username,
				)
			);
			return;
		}
		// A wrong password for an account that exists (incorrect_password), or another refusal of a real account.
		$u = get_user_by( 'login', $username );
		if ( ! $u && is_email( $username ) ) {
			$u = get_user_by( 'email', $username );
		}
		if ( ! $u ) {
			self::log( 'SimpleUserLogger', 'user_unknown_login_failed', 'warning', $base + array( 'failed_username' => $username, '_name' => $username, 'error_code' => $code ) );
			return;
		}
		$ctx = $base + array(
			'login_id'     => (int) $u->ID,
			'login_email'  => $u->user_email,
			'login'        => $u->user_login,
			'_name'        => $u->user_login,
			'_object_type' => 'user',
			'_object_id'   => (int) $u->ID,
			'_object_name' => $u->user_login,
		);
		if ( '' !== $code && 'incorrect_password' !== $code ) {
			$ctx['error_code'] = $code;
		}
		self::log( 'SimpleUserLogger', 'user_login_failed', 'warning', $ctx );
	}

	/**
	 * An application password was refused on the REST API (XML-RPC refusals arrive through wp_login_failed).
	 *
	 * @param WP_Error $error Why.
	 */
	public static function app_password_failed( $error ) {
		if ( ! isset( $_SERVER['PHP_AUTH_USER'] ) || self::$app_fail ) {
			return;
		}
		self::$app_fail = true;
		$name           = mb_substr( sanitize_text_field( wp_unslash( (string) $_SERVER['PHP_AUTH_USER'] ) ), 0, 200 );
		$code           = is_wp_error( $error ) ? (string) $error->get_error_code() : '';
		$ctx            = array(
			'_initiator'             => 'web_user',
			'error_code'             => $code,
			'error_message'          => is_wp_error( $error ) ? wp_strip_all_tags( $error->get_error_message() ) : '',
			'request_uri'            => isset( $_SERVER['REQUEST_URI'] ) ? mb_substr( sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ), 0, 1000 ) : '',
			'request_method'         => isset( $_SERVER['REQUEST_METHOD'] ) ? mb_substr( sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_METHOD'] ) ), 0, 20 ) : '',
			'server_http_user_agent' => self::ua(),
			'_group'                 => 'failed_user_login',
			'_name'                  => $name,
		);
		if ( in_array( $code, array( 'invalid_username', 'invalid_email' ), true ) ) {
			$ctx['failed_username'] = $name;
			self::log( 'SimpleUserLogger', 'user_application_password_unknown_login_failed', 'warning', $ctx );
			return;
		}
		$ctx['login'] = $name;
		$u            = '' !== $name ? get_user_by( 'login', $name ) : false;
		if ( ! $u && is_email( $name ) ) {
			$u = get_user_by( 'email', $name );
		}
		if ( $u ) {
			$ctx['login_id']    = (int) $u->ID;
			$ctx['login_email'] = $u->user_email;
		}
		self::log( 'SimpleUserLogger', 'user_application_password_login_failed', 'warning', $ctx );
	}

	public static function user_register( $user_id ) {
		$u = get_userdata( (int) $user_id );
		if ( ! $u ) {
			return;
		}
		// Whether the new user was emailed is read only from the Add New User form, after its own nonce and capability.
		$notify = 0;
		if ( isset( $_POST['_wpnonce_create-user'], $_POST['send_user_notification'] ) && current_user_can( 'create_users' ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce_create-user'] ) ), 'create-user' ) ) {
			$notify = absint( $_POST['send_user_notification'] ) > 0 ? 1 : 0;
		}
		self::log(
			'SimpleUserLogger',
			'user_created',
			'info',
			array(
				'created_user_id'         => (int) $u->ID,
				'created_user_email'      => $u->user_email,
				'created_user_login'      => $u->user_login,
				'created_user_first_name' => $u->first_name,
				'created_user_last_name'  => $u->last_name,
				'created_user_url'        => $u->user_url,
				'created_user_role'       => implode( ', ', (array) $u->roles ),
				'send_user_notification'  => $notify,
				'_object_type'            => 'user',
				'_object_id'              => (int) $u->ID,
				'_object_name'            => $u->user_login,
			)
		);
	}

	public static function user_delete( $user_id, $reassign = null ) {
		$u = get_userdata( (int) $user_id );
		if ( ! $u ) {
			return;
		}
		self::log(
			'SimpleUserLogger',
			'user_deleted',
			'notice',
			array(
				'deleted_user_id'    => (int) $u->ID,
				'deleted_user_email' => $u->user_email,
				'deleted_user_login' => $u->user_login,
				'deleted_user_role'  => implode( ', ', (array) $u->roles ),
				// Taken before the account goes (the audit snapshot): who it was, since when, and how much it had written.
				'deleted_user_display_name' => $u->display_name,
				'deleted_user_registered'   => $u->user_registered,
				'deleted_user_posts'        => (int) count_user_posts( (int) $u->ID, get_post_types( array( 'public' => true ) ), false ),
				'reassign_user_id'   => $reassign,
				'_object_type'       => 'user',
				'_object_id'         => (int) $u->ID,
				'_object_name'       => $u->user_login,
			)
		);
	}

	/** Profile fields compared before and after a save (Simple History's list). */
	const PROFILE_FIELDS = array( 'user_login', 'user_pass', 'user_nicename', 'user_email', 'user_url', 'display_name', 'nickname', 'first_name', 'last_name', 'description', 'rich_editing', 'syntax_highlighting', 'comment_shortcuts', 'admin_color', 'use_ssl', 'show_admin_bar_front', 'locale' );

	public static function profile_collect( $data, $update = false, $user_id = null, $userdata = array() ) {
		if ( ! $update || ! $user_id ) {
			return $data;
		}
		if ( ! in_array( self::screen(), array( 'user-edit', 'profile' ), true ) && ! DoctorX_Hardening_Activity::is_rest() && ! self::cli() ) {
			return $data;
		}
		$before = get_user_by( 'ID', (int) $user_id );
		if ( ! $before instanceof WP_User ) {
			return $data;
		}
		$ctx = self::user_ctx( $before, 'edited_user' );
		foreach ( (array) $userdata as $k => $new ) {
			if ( ! in_array( $k, self::PROFILE_FIELDS, true ) ) {
				continue;
			}
			$old = $before->get( $k );
			if ( 'user_pass' === $k ) {
				if ( (string) $new !== (string) $old ) {
					$ctx['edited_user_password_changed'] = '1';
				}
				continue;
			}
			if ( is_scalar( $new ) && (string) $new !== (string) $old ) {
				$ctx[ 'user_prev_' . $k ] = (string) $old;
				$ctx[ 'user_new_' . $k ]  = (string) $new;
			}
		}
		$ctx['_prev_roles']                     = (array) $before->roles;
		self::$profile[ (int) $user_id ] = $ctx;
		return $data;
	}

	public static function profile_commit( $user_id ) {
		$ctx = isset( self::$profile[ (int) $user_id ] ) ? self::$profile[ (int) $user_id ] : null;
		unset( self::$profile[ (int) $user_id ] );
		if ( ! $ctx ) {
			return;
		}
		$u    = get_user_by( 'ID', (int) $user_id );
		$prev = (array) $ctx['_prev_roles'];
		unset( $ctx['_prev_roles'] );
		$now = $u ? (array) $u->roles : array();
		if ( array_diff( $now, $prev ) ) {
			$ctx['user_added_roles'] = implode( ', ', array_values( array_diff( $now, $prev ) ) );
		}
		if ( array_diff( $prev, $now ) ) {
			$ctx['user_removed_roles'] = implode( ', ', array_values( array_diff( $prev, $now ) ) );
		}
		$changed = isset( $ctx['edited_user_password_changed'] ) || isset( $ctx['user_added_roles'] ) || isset( $ctx['user_removed_roles'] );
		foreach ( array_keys( $ctx ) as $k ) {
			$changed = $changed || 0 === strpos( $k, 'user_new_' );
		}
		if ( ! $changed ) {
			return;
		}
		$ctx['_object_type'] = 'user';
		$ctx['_object_id']   = (int) $user_id;
		$ctx['_object_name'] = $ctx['edited_user_login'];
		self::log( 'SimpleUserLogger', 'user_updated_profile', 'info', $ctx );
	}

	public static function set_role( $user_id, $role, $old_roles = array() ) {
		if ( 'users' !== self::screen() && ! DoctorX_Hardening_Activity::is_rest() && ! self::cli() ) {
			return; // The profile screen's own save records the change (profile_commit).
		}
		if ( empty( $old_roles ) ) {
			return; // A new user: user_created says the role.
		}
		$u = get_user_by( 'ID', (int) $user_id );
		if ( ! $u ) {
			return;
		}
		$old_roles = (array) $old_roles;
		self::log(
			'SimpleUserLogger',
			'user_role_updated',
			'notice',
			self::user_ctx( $u, 'edited_user' ) + array(
				'new_role'     => (string) $role,
				'old_role'     => (string) reset( $old_roles ),
				'_object_type' => 'user',
				'_object_id'   => (int) $u->ID,
				'_object_name' => $u->user_login,
			)
		);
	}

	public static function cli_role_added( $user_id, $role ) {
		self::cli_role( $user_id, $role, 'user_role_added' );
	}

	public static function cli_role_removed( $user_id, $role ) {
		self::cli_role( $user_id, $role, 'user_role_removed' );
	}

	private static function cli_role( $user_id, $role, $key ) {
		if ( ! self::cli() || doing_action( 'set_user_role' ) ) {
			return;
		}
		$u = get_user_by( 'ID', (int) $user_id );
		if ( $u ) {
			self::log( 'SimpleUserLogger', $key, 'info', self::user_ctx( $u, 'edited_user' ) + array( 'roles' => (string) $role, '_object_type' => 'user', '_object_id' => (int) $u->ID, '_object_name' => $u->user_login ) );
		}
	}

	public static function reset_link( $message, $key = '', $user_login = '', $user_data = null ) {
		$ctx = array(
			'user_login' => (string) $user_login,
			'user_email' => $user_data instanceof WP_User ? $user_data->user_email : '',
		);
		// Asked for on the sign-in page (by a visitor), not on the Users screen: WordPress's own page name says which.
		if ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) {
			$ctx['_initiator'] = 'web_user';
		}
		if ( $user_data instanceof WP_User ) {
			$ctx['_object_type'] = 'user';
			$ctx['_object_id']   = (int) $user_data->ID;
			$ctx['_object_name'] = $user_data->user_login;
		}
		self::log( 'SimpleUserLogger', 'user_requested_password_reset_link', 'notice', $ctx );
		return $message;
	}

	/**
	 * A password was reset with an emailed link. Fires after WordPress checked the reset key and saved the new password
	 * (after_password_reset), so nothing from the request is read here.
	 *
	 * @param WP_User $user Whose password.
	 */
	public static function password_reset( $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}
		self::log(
			'SimpleUserLogger',
			'user_password_reseted',
			'info',
			array(
				'_initiator'   => 'wp_user',
				'_user_id'     => (int) $user->ID,
				'_user_login'  => $user->user_login,
				'_user_email'  => $user->user_email,
				'_object_type' => 'user',
				'_object_id'   => (int) $user->ID,
				'_object_name' => $user->user_login,
			)
		);
	}

	public static function sessions_destroyed() {
		// Runs before WordPress's own handler: the same nonce and capability WordPress checks come first, nothing is used before.
		if ( ! isset( $_POST['user_id'], $_POST['nonce'] ) ) {
			return;
		}
		$uid = absint( $_POST['user_id'] );
		if ( ! $uid || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['nonce'] ) ), 'update-user_' . $uid ) || ! current_user_can( 'edit_user', $uid ) ) {
			return;
		}
		$u = get_userdata( $uid );
		if ( ! $u ) {
			return;
		}
		if ( (int) $u->ID === get_current_user_id() ) {
			self::log( 'SimpleUserLogger', 'user_session_destroy_others', 'info', array() );
		} else {
			self::log( 'SimpleUserLogger', 'user_session_destroy_everywhere', 'info', array( 'user_id' => (int) $u->ID, 'user_login' => $u->user_login, 'user_display_name' => $u->display_name, '_object_type' => 'user', '_object_id' => (int) $u->ID, '_object_name' => $u->user_login ) );
		}
	}

	public static function admin_email_confirmed() {
		if ( empty( $_POST['confirm_admin_email_nonce'] ) || empty( $_POST['correct-admin-email'] ) ) {
			return;
		}
		if ( ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['confirm_admin_email_nonce'] ) ), 'confirm_admin_email' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		self::log( 'SimpleUserLogger', 'user_admin_email_confirm_correct_clicked', 'info', array( 'admin_email' => (string) get_option( 'admin_email' ) ) );
	}

	public static function app_password_created( $user_id, $item = array() ) {
		self::app_password( $user_id, $item, 'user_application_password_created' );
	}

	public static function app_password_revoked( $user_id, $item = array() ) {
		self::app_password( $user_id, $item, 'user_application_password_revoked' );
	}

	private static function app_password( $user_id, $item, $key ) {
		$u = get_user_by( 'ID', (int) $user_id );
		if ( ! $u ) {
			return;
		}
		self::log( 'SimpleUserLogger', $key, 'info', self::user_ctx( $u, 'edited_user' ) + array( 'application_password_name' => isset( $item['name'] ) ? (string) $item['name'] : '', '_object_type' => 'user', '_object_id' => (int) $u->ID, '_object_name' => $u->user_login ) );
	}

	public static function page_denied() {
		// The page WordPress itself resolved for this request (wp-admin/admin.php sets $plugin_page), not the address.
		$page = isset( $GLOBALS['plugin_page'] ) && is_string( $GLOBALS['plugin_page'] ) ? sanitize_text_field( $GLOBALS['plugin_page'] ) : '';
		$full = ( isset( $GLOBALS['pagenow'] ) ? (string) $GLOBALS['pagenow'] : '' ) . ( '' !== $page ? '?page=' . $page : '' );
		self::log( 'SimpleUserLogger', 'user_admin_page_access_denied', 'info', array( 'admin_page' => $full ) );
	}

	/**
	 * DoctorX Hardening's own two-step sign-in, switched on or off for one person.
	 *
	 * @param int    $user_id Whose.
	 * @param string $what    'on', 'off' or 'codes'.
	 */
	public static function two_step_user( $user_id, $what, $unused = null ) {
		$u = get_user_by( 'ID', (int) $user_id );
		if ( ! $u ) {
			return;
		}
		$key = 'on' === $what ? 'two_step_user_on' : ( 'codes' === $what ? 'two_step_new_codes' : 'two_step_user_off' );
		self::log( 'DoctorXHardening', $key, 'off' === $what ? 'notice' : 'info', self::user_ctx( $u, 'edited_user' ) + array( '_object_type' => 'user', '_object_id' => (int) $u->ID, '_object_name' => $u->user_login ) );
	}

	/** @param bool $on Two-step sign-in offered to everybody (true) or stopped (false). */
	public static function two_step_site( $on ) {
		self::log( 'DoctorXHardening', $on ? 'two_step_site_on' : 'two_step_site_off', $on ? 'info' : 'warning', array() );
	}

	/* ------------------------------------------------------------------ posts */

	public static function post_before( $post_id ) {
		$p = get_post( (int) $post_id );
		if ( $p ) {
			self::$before_post[ (int) $post_id ] = clone $p;
		}
	}

	/** The site editor's post types and their event keys. */
	private static function editor_keys( $type, $post ) {
		switch ( $type ) {
			case 'wp_template':
				return 'template';
			case 'wp_template_part':
				return 'template_part';
			case 'wp_global_styles':
				return 'global_styles';
			case 'wp_navigation':
				return 'navigation_menu';
			case 'wp_font_family':
				return 'font_family';
			case 'wp_block':
				return 'unsynced' === get_post_meta( $post->ID, 'wp_pattern_sync_status', true ) ? 'unsynced_pattern' : 'synced_pattern';
		}
		return '';
	}

	public static function post_status( $new, $old, $post ) {
		if ( ! $post instanceof WP_Post || wp_is_post_revision( $post ) || wp_is_post_autosave( $post ) || ( defined( 'WP_IMPORTING' ) && WP_IMPORTING ) ) {
			return;
		}
		if ( 'auto-draft' === $new || ( 'auto-draft' === $old && 'inherit' === $new ) ) {
			return;
		}
		$type = (string) $post->post_type;
		$ed   = self::editor_keys( $type, $post );
		if ( '' !== $ed ) {
			$what = in_array( $old, array( 'new', 'auto-draft' ), true ) ? 'created' : ( 'trash' === $new ? 'trashed' : ( 'trash' === $old ? 'restored' : 'updated' ) );
			if ( 'global_styles' === $ed ) {
				$key = 'global_styles_updated';
			} elseif ( in_array( $ed, array( 'template', 'template_part' ), true ) && in_array( $what, array( 'trashed', 'restored' ), true ) ) {
				$key = $ed . '_updated';
			} elseif ( 'font_family' === $ed && in_array( $what, array( 'trashed', 'restored' ), true ) ) {
				$key = 'font_family_updated';
			} else {
				$key = $ed . '_' . $what;
			}
			$sig = md5( $new . '|' . $post->post_title . '|' . $post->post_content );
			if ( 'updated' === $what && isset( self::$updated[ $post->ID ] ) && self::$updated[ $post->ID ] === $sig ) {
				return;
			}
			self::$updated[ $post->ID ] = $sig;
			$title                      = 'font_family' === $ed ? 'font_family_name' : 'post_title';
			self::log( 'SiteEditorLogger', $key, 'info', array( 'post_id' => (int) $post->ID, 'post_type' => $type, $title => $post->post_title, '_object_type' => $type, '_object_id' => (int) $post->ID, '_object_name' => $post->post_title ) );
			return;
		}
		/**
		 * Post types the activity record leaves out (as Simple History's simple_history/post_logger/skip_posttypes).
		 *
		 * @param string[] $types Post type names.
		 */
		$skip = (array) apply_filters( 'doctorx_hardening_activity_skip_post_types', self::SKIP_TYPES );
		if ( in_array( $type, $skip, true ) ) {
			return;
		}
		$ctx = array(
			'post_id'          => (int) $post->ID,
			'post_type'        => $type,
			'post_title'       => $post->post_title,
			'post_prev_status' => (string) $old,
			'post_new_status'  => (string) $new,
			'_object_type'     => $type,
			'_object_id'       => (int) $post->ID,
			'_object_name'     => $post->post_title,
		);
		$sig = md5( $new . '|' . $post->post_title . '|' . $post->post_name . '|' . $post->post_content . '|' . $post->post_excerpt . '|' . $post->post_date . '|' . $post->post_author . '|' . $post->post_parent );
		if ( in_array( $old, array( 'new', 'auto-draft' ), true ) ) {
			self::$updated[ $post->ID ] = $sig;
			self::log( 'SimplePostLogger', 'post_created', 'info', $ctx );
			return;
		}
		if ( 'trash' === $new && 'trash' !== $old ) {
			self::log( 'SimplePostLogger', 'post_trashed', 'info', $ctx );
			return;
		}
		if ( 'trash' === $old && 'trash' !== $new ) {
			self::log( 'SimplePostLogger', 'post_restored', 'info', $ctx );
			return;
		}
		if ( isset( self::$updated[ $post->ID ] ) && self::$updated[ $post->ID ] === $sig ) {
			return; // The block editor saves twice (the post, then its boxes), and a save with nothing changed after a recorded one: one event.
		}
		self::$updated[ $post->ID ] = $sig;
		$before                     = isset( self::$before_post[ $post->ID ] ) ? self::$before_post[ $post->ID ] : null;
		if ( $before ) {
			foreach ( array( 'post_title', 'post_name', 'post_content', 'post_excerpt', 'post_status', 'post_date', 'post_author', 'post_parent', 'menu_order', 'comment_status', 'ping_status', 'post_password' ) as $f ) {
				$o = (string) $before->$f;
				$n = (string) $post->$f;
				if ( $o === $n ) {
					continue;
				}
				if ( 'post_password' === $f ) {
					$ctx['post_password_changed'] = 1;
					continue;
				}
				$ctx[ 'post_prev_' . $f ] = mb_substr( $o, 0, 20000 );
				$ctx[ 'post_new_' . $f ]  = mb_substr( $n, 0, 20000 );
			}
			if ( isset( $ctx['post_prev_post_content'] ) ) {
				$ctx['post_content_changed'] = 1;
			}
		}
		self::log( 'SimplePostLogger', 'post_updated', 'info', $ctx );
	}

	public static function post_delete( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( ! $post || wp_is_post_revision( $post ) || 'auto-draft' === $post->post_status || ( defined( 'WP_IMPORTING' ) && WP_IMPORTING ) ) {
			return;
		}
		$type = (string) $post->post_type;
		$ed   = self::editor_keys( $type, $post );
		if ( '' !== $ed && 'global_styles' !== $ed ) {
			self::log( 'SiteEditorLogger', $ed . '_deleted', 'info', array( 'post_id' => (int) $post->ID, 'post_type' => $type, 'font_family' === $ed ? 'font_family_name' : 'post_title' => $post->post_title, '_object_type' => $type, '_object_id' => (int) $post->ID, '_object_name' => $post->post_title ) );
			return;
		}
		if ( in_array( $type, (array) apply_filters( 'doctorx_hardening_activity_skip_post_types', self::SKIP_TYPES ), true ) ) {
			return;
		}
		self::log( 'SimplePostLogger', 'post_deleted', 'info', array( 'post_id' => (int) $post->ID, 'post_type' => $type, 'post_title' => $post->post_title, '_object_type' => $type, '_object_id' => (int) $post->ID, '_object_name' => $post->post_title ) );
	}

	public static function front_page( $old, $new ) {
		self::page_setting( $old, $new, 'page_set_as_homepage', 'page_removed_as_homepage' );
	}

	public static function posts_page( $old, $new ) {
		self::page_setting( $old, $new, 'page_set_as_posts_page', 'page_removed_as_posts_page' );
	}

	private static function page_setting( $old, $new, $set, $removed ) {
		if ( (int) $old === (int) $new ) {
			return;
		}
		$p = (int) $new ? get_post( (int) $new ) : get_post( (int) $old );
		if ( ! $p ) {
			return;
		}
		self::log( 'SimplePostLogger', (int) $new ? $set : $removed, 'info', array( 'post_id' => (int) $p->ID, 'post_type' => $p->post_type, 'post_title' => $p->post_title, '_object_type' => $p->post_type, '_object_id' => (int) $p->ID, '_object_name' => $p->post_title ) );
	}

	/* ------------------------------------------------------------------ media */

	private static function media_ctx( $id ) {
		$p    = get_post( (int) $id );
		$file = (string) get_attached_file( (int) $id );
		return array(
			'post_type'          => $p ? get_post_type_object( $p->post_type )->labels->singular_name : 'attachment',
			'attachment_id'      => (int) $id,
			'attachment_title'   => $p ? $p->post_title : '',
			'attachment_filename' => '' !== $file ? wp_basename( $file ) : '',
			'attachment_mime'    => $p ? (string) $p->post_mime_type : '',
			'attachment_filesize' => '' !== $file && file_exists( $file ) ? (int) filesize( $file ) : 0,
			'_object_type'       => 'attachment',
			'_object_id'         => (int) $id,
			'_object_name'       => $p ? $p->post_title : '',
		);
	}

	public static function media_added( $id ) {
		$ctx              = self::media_ctx( $id );
		$ctx['post_type'] = 'attachment';
		self::log( 'SimpleMediaLogger', 'attachment_created', 'info', $ctx );
	}

	public static function media_updated( $id, $after = null, $before = null ) {
		$ctx              = self::media_ctx( $id );
		$ctx['post_type'] = 'attachment';
		if ( $after instanceof WP_Post && $before instanceof WP_Post ) {
			foreach ( array( 'post_title' => 'title', 'post_excerpt' => 'caption', 'post_content' => 'description', 'post_name' => 'slug' ) as $f => $label ) {
				if ( (string) $before->$f !== (string) $after->$f ) {
					$ctx[ 'attachment_' . $label . '_prev' ] = (string) $before->$f;
					$ctx[ 'attachment_' . $label . '_new' ]  = (string) $after->$f;
				}
			}
		}
		self::log( 'SimpleMediaLogger', 'attachment_updated', 'info', $ctx );
	}

	public static function media_deleted( $id ) {
		$ctx              = self::media_ctx( $id );
		$ctx['post_type'] = 'attachment';
		self::log( 'SimpleMediaLogger', 'attachment_deleted', 'info', $ctx );
	}

	public static function media_image_edited( $override, $filename = '', $image = null, $mime_type = '', $post_id = 0 ) {
		if ( $post_id ) {
			// What was done (save, scale, restore) is read only with the image editor's own nonce for this image.
			$do = '';
			if ( isset( $_REQUEST['do'] ) && current_user_can( 'edit_post', (int) $post_id ) && false !== check_ajax_referer( 'image_editor-' . (int) $post_id, false, false ) ) {
				$do = sanitize_key( wp_unslash( (string) $_REQUEST['do'] ) );
			}
			$ctx             = self::media_ctx( $post_id );
			$ctx['post_type'] = 'attachment';
			$ctx['action']   = $do;
			self::log( 'SimpleMediaLogger', 'attachment_image_edited', 'info', $ctx );
		}
		return $override;
	}

	/* ------------------------------------------------------------------ plugins, themes, core */

	private static function plugin_ctx( $file ) {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$path = WP_PLUGIN_DIR . '/' . $file;
		$d    = file_exists( $path ) ? get_plugin_data( $path, false, false ) : array();
		$slug = false !== strpos( (string) $file, '/' ) ? dirname( (string) $file ) : basename( (string) $file, '.php' );
		return array(
			'plugin_name'         => isset( $d['Name'] ) && '' !== $d['Name'] ? $d['Name'] : $slug,
			'plugin_slug'         => $slug,
			'plugin_title'        => isset( $d['Title'] ) ? wp_strip_all_tags( $d['Title'] ) : '',
			'plugin_description'  => isset( $d['Description'] ) ? mb_substr( wp_strip_all_tags( $d['Description'] ), 0, 500 ) : '',
			'plugin_author'       => isset( $d['Author'] ) ? wp_strip_all_tags( $d['Author'] ) : '',
			'plugin_version'      => isset( $d['Version'] ) ? $d['Version'] : '',
			'plugin_url'          => isset( $d['PluginURI'] ) ? $d['PluginURI'] : '',
			'plugin_requires_wp'  => isset( $d['RequiresWP'] ) ? $d['RequiresWP'] : '',
			'plugin_requires_php' => isset( $d['RequiresPHP'] ) ? $d['RequiresPHP'] : '',
			'plugin_main_file_path' => (string) $file,
			'_object_type'        => 'plugin',
			'_object_name'        => isset( $d['Name'] ) && '' !== $d['Name'] ? $d['Name'] : $slug,
		);
	}

	public static function remember_versions( $response, $extra = array() ) {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! empty( $extra['plugin'] ) && file_exists( WP_PLUGIN_DIR . '/' . $extra['plugin'] ) ) {
			$d = get_plugin_data( WP_PLUGIN_DIR . '/' . $extra['plugin'], false, false );
			self::$versions[ 'plugin:' . $extra['plugin'] ] = isset( $d['Version'] ) ? $d['Version'] : '';
		}
		if ( ! empty( $extra['theme'] ) ) {
			$t = wp_get_theme( (string) $extra['theme'] );
			if ( $t->exists() ) {
				self::$versions[ 'theme:' . $extra['theme'] ] = $t->get( 'Version' );
			}
		}
		return $response;
	}

	public static function plugin_activated( $file, $network = false ) {
		$ctx = self::plugin_ctx( $file );
		if ( $network ) {
			$ctx['network_wide'] = 1;
		}
		self::log( 'SimplePluginLogger', 'plugin_activated', 'info', $ctx );
	}

	public static function plugin_deactivated( $file, $network = false ) {
		$ctx = self::plugin_ctx( $file );
		if ( $network ) {
			$ctx['network_wide'] = 1;
		}
		self::log( 'SimplePluginLogger', 'plugin_deactivated', 'info', $ctx );
	}

	public static function plugin_before_delete( $file ) {
		self::$versions[ 'del:' . $file ] = self::plugin_ctx( $file );
	}

	public static function plugin_deleted( $file, $deleted ) {
		if ( ! $deleted ) {
			return;
		}
		$ctx = isset( self::$versions[ 'del:' . $file ] ) ? self::$versions[ 'del:' . $file ] : self::plugin_ctx( $file );
		self::log( 'SimplePluginLogger', 'plugin_deleted', 'info', $ctx );
	}

	/**
	 * An install or update finished (one item or several; plugins, themes, translations, WordPress itself).
	 *
	 * @param WP_Upgrader $upgrader The upgrader.
	 * @param array       $extra    type, action, plugins/themes/translations.
	 */
	public static function upgraded( $upgrader, $extra = array() ) {
		$type   = isset( $extra['type'] ) ? (string) $extra['type'] : '';
		$action = isset( $extra['action'] ) ? (string) $extra['action'] : '';
		$auto   = doing_action( 'wp_maybe_auto_update' ) || ( class_exists( 'WP_Automatic_Updater', false ) && wp_doing_cron() );
		$base   = $auto ? array( '_initiator' => 'wp' ) : array();
		if ( 'plugin' === $type ) {
			if ( 'install' === $action ) {
				$file = is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ? (string) $upgrader->plugin_info() : '';
				if ( '' === $file ) {
					return;
				}
				$ctx = self::plugin_ctx( $file ) + $base;
				// Where the plugin came from, as the installer itself was told (WordPress sets the skin's type to "upload" for a zip).
				$ctx['plugin_install_source'] = isset( $upgrader->skin->type ) && 'upload' === $upgrader->skin->type ? 'upload' : 'web';
				if ( ! empty( $upgrader->skin->overwrite ) ) {
					$prev = isset( self::$versions[ 'plugin:' . $file ] ) ? self::$versions[ 'plugin:' . $file ] : '';
					$ctx['plugin_prev_version'] = $prev;
					$key = version_compare( $ctx['plugin_version'], $prev, '<' ) ? 'plugin_downgraded' : ( $ctx['plugin_version'] === $prev ? 'plugin_reinstalled' : 'plugin_updated' );
					self::log( 'SimplePluginLogger', $key, 'info', $ctx );
					return;
				}
				self::log( 'SimplePluginLogger', 'plugin_installed', 'info', $ctx );
				return;
			}
			if ( 'update' === $action ) {
				$files = ! empty( $extra['plugins'] ) ? (array) $extra['plugins'] : ( ! empty( $extra['plugin'] ) ? array( $extra['plugin'] ) : array() );
				$bulk  = ! empty( $extra['bulk'] );
				foreach ( $files as $file ) {
					$ctx                        = self::plugin_ctx( $file ) + $base;
					$ctx['plugin_prev_version'] = isset( self::$versions[ 'plugin:' . $file ] ) ? self::$versions[ 'plugin:' . $file ] : '';
					if ( '' !== $ctx['plugin_prev_version'] && $ctx['plugin_prev_version'] === $ctx['plugin_version'] ) {
						continue; // Nothing changed (a failed update is recorded by install_result()).
					}
					self::log( 'SimplePluginLogger', $bulk ? 'plugin_bulk_updated' : 'plugin_updated', 'info', $ctx );
				}
			}
			return;
		}
		if ( 'theme' === $type ) {
			if ( 'install' === $action ) {
				$slug = is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) && $upgrader->theme_info() ? $upgrader->theme_info()->get_stylesheet() : '';
				if ( '' === $slug ) {
					return;
				}
				$t = wp_get_theme( $slug );
				self::log( 'SimpleThemeLogger', 'theme_installed', 'info', $base + array( 'theme_slug' => $slug, 'theme_name' => $t->get( 'Name' ), 'theme_version' => $t->get( 'Version' ), 'theme_author' => wp_strip_all_tags( $t->get( 'Author' ) ), 'theme_description' => mb_substr( wp_strip_all_tags( $t->get( 'Description' ) ), 0, 500 ), '_object_type' => 'theme', '_object_name' => $t->get( 'Name' ) ) );
				return;
			}
			if ( 'update' === $action ) {
				$slugs = ! empty( $extra['themes'] ) ? (array) $extra['themes'] : ( ! empty( $extra['theme'] ) ? array( $extra['theme'] ) : array() );
				foreach ( $slugs as $slug ) {
					$t    = wp_get_theme( $slug );
					$prev = isset( self::$versions[ 'theme:' . $slug ] ) ? self::$versions[ 'theme:' . $slug ] : '';
					$ver  = $t->get( 'Version' );
					$key  = '' !== $prev && version_compare( $ver, $prev, '<' ) ? 'theme_downgraded' : ( '' !== $prev && $ver === $prev ? 'theme_reinstalled' : 'theme_updated' );
					self::log( 'SimpleThemeLogger', $key, 'info', $base + array( 'theme_slug' => $slug, 'theme_name' => $t->get( 'Name' ), 'theme_version' => $ver, 'theme_prev_version' => $prev, '_object_type' => 'theme', '_object_name' => $t->get( 'Name' ) ) );
				}
			}
			return;
		}
		if ( 'translation' === $type && ! empty( $extra['translations'] ) ) {
			foreach ( (array) $extra['translations'] as $tr ) {
				$tr   = (array) $tr;
				$name = isset( $tr['slug'] ) ? (string) $tr['slug'] : '';
				if ( isset( $tr['type'] ) && 'core' === $tr['type'] ) {
					$name = 'WordPress';
				}
				self::log( 'SH_Translations_Logger', 'translations_updated', 'info', $base + array( 'name' => $name, 'language' => isset( $tr['language'] ) ? (string) $tr['language'] : '', 'translation' => wp_json_encode( $tr ) ) );
			}
		}
	}

	/** A plugin or theme update or install that failed. */
	public static function install_result( $result, $extra = array() ) {
		if ( ! is_wp_error( $result ) ) {
			return $result;
		}
		$ctx = array( 'error_code' => $result->get_error_code(), 'error_message' => wp_strip_all_tags( $result->get_error_message() ) );
		if ( ! empty( $extra['plugin'] ) ) {
			self::log( 'SimplePluginLogger', 'plugin_update_failed', 'error', self::plugin_ctx( $extra['plugin'] ) + $ctx );
		} elseif ( ! empty( $extra['theme'] ) ) {
			$t = wp_get_theme( (string) $extra['theme'] );
			self::log( 'SimpleThemeLogger', 'theme_update_failed', 'error', $ctx + array( 'theme_slug' => (string) $extra['theme'], 'theme_name' => $t->get( 'Name' ), '_object_type' => 'theme', '_object_name' => $t->get( 'Name' ) ) );
		}
		return $result;
	}

	public static function theme_switched( $name, $new_theme = null, $old_theme = null ) {
		self::log(
			'SimpleThemeLogger',
			'theme_switched',
			'info',
			array(
				'theme_name'         => (string) $name,
				'theme_version'      => $new_theme instanceof WP_Theme ? $new_theme->get( 'Version' ) : '',
				'prev_theme_name'    => $old_theme instanceof WP_Theme ? $old_theme->get( 'Name' ) : '',
				'prev_theme_version' => $old_theme instanceof WP_Theme ? $old_theme->get( 'Version' ) : '',
				'_object_type'       => 'theme',
				'_object_name'       => (string) $name,
			)
		);
	}

	public static function theme_before_delete( $stylesheet ) {
		$t                                   = wp_get_theme( (string) $stylesheet );
		self::$versions[ 'deltheme:' . $stylesheet ] = array( 'theme_slug' => (string) $stylesheet, 'theme_name' => $t->get( 'Name' ), 'theme_version' => $t->get( 'Version' ), '_object_type' => 'theme', '_object_name' => $t->get( 'Name' ) );
	}

	public static function theme_deleted( $stylesheet, $deleted ) {
		if ( $deleted && isset( self::$versions[ 'deltheme:' . $stylesheet ] ) ) {
			self::log( 'SimpleThemeLogger', 'theme_deleted', 'info', self::$versions[ 'deltheme:' . $stylesheet ] );
		}
	}

	/** The Customizer saved: one event per setting that changed. */
	public static function customized( $manager ) {
		if ( ! $manager instanceof WP_Customize_Manager ) {
			return;
		}
		foreach ( (array) $manager->unsanitized_post_values() as $id => $value ) {
			self::log( 'SimpleThemeLogger', 'appearance_customized', 'info', array( 'setting_id' => (string) $id, 'setting_new_value' => is_scalar( $value ) ? mb_substr( (string) $value, 0, 2000 ) : wp_json_encode( $value ) ) );
			if ( 'background_image' === $id || 'background_color' === $id ) {
				self::log( 'SimpleThemeLogger', 'custom_background_changed', 'info', array( 'setting_id' => (string) $id ) );
			}
		}
	}

	public static function widgets_moved( $old, $new ) {
		$old = is_array( $old ) ? $old : array();
		$new = is_array( $new ) ? $new : array();
		foreach ( array_keys( $old + $new ) as $sidebar ) {
			if ( 'array_version' === $sidebar ) {
				continue;
			}
			$widgets = isset( $new[ $sidebar ] ) && is_array( $new[ $sidebar ] ) ? $new[ $sidebar ] : array();
			$before  = isset( $old[ $sidebar ] ) && is_array( $old[ $sidebar ] ) ? $old[ $sidebar ] : array();
			foreach ( array_diff( $widgets, $before ) as $w ) {
				self::log( 'SimpleThemeLogger', 'widget_added', 'info', array( 'widget_id_base' => preg_replace( '/-\d+$/', '', (string) $w ), 'widget_id' => (string) $w, 'sidebar_id' => (string) $sidebar ) );
			}
			foreach ( array_diff( $before, $widgets ) as $w ) {
				self::log( 'SimpleThemeLogger', 'widget_removed', 'info', array( 'widget_id_base' => preg_replace( '/-\d+$/', '', (string) $w ), 'widget_id' => (string) $w, 'sidebar_id' => (string) $sidebar ) );
			}
			if ( ! array_diff( $widgets, $before ) && ! array_diff( $before, $widgets ) && array_values( $widgets ) !== array_values( $before ) ) {
				self::log( 'SimpleThemeLogger', 'widget_order_changed', 'info', array( 'widget_id_base' => '', 'sidebar_id' => (string) $sidebar ) );
			}
		}
	}

	public static function widget_edited( $instance, $new = array(), $old = array(), $widget = null ) {
		if ( $instance !== $old && $widget instanceof WP_Widget ) {
			// The widget area is read from the Widgets screen's form only with that form's own nonce; otherwise
			// it is looked up from where the widget is placed.
			$sidebar = '';
			if ( isset( $_POST['sidebar'], $_POST['savewidgets'] ) && current_user_can( 'edit_theme_options' ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['savewidgets'] ) ), 'save-sidebar-widgets' ) ) {
				$sidebar = sanitize_key( wp_unslash( (string) $_POST['sidebar'] ) );
			} elseif ( ! empty( $widget->id ) && function_exists( 'wp_find_widgets_sidebar' ) ) {
				$sidebar = (string) wp_find_widgets_sidebar( (string) $widget->id );
			}
			self::log( 'SimpleThemeLogger', 'widget_edited', 'info', array( 'widget_id_base' => (string) $widget->id_base, 'sidebar_id' => $sidebar ) );
		}
		return $instance;
	}

	public static function core_updated( $new_version ) {
		global $pagenow;
		$auto = 'update-core.php' !== $pagenow;
		$prev = isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';
		self::log( 'SimpleCoreUpdatesLogger', $auto ? 'core_auto_updated' : 'core_updated', 'notice', ( $auto ? array( '_initiator' => 'wp' ) : array() ) + array( 'prev_version' => $prev, 'new_version' => (string) $new_version, 'auto_update' => $auto ? 1 : 0 ) );
	}

	public static function core_db_updated( $old, $new ) {
		if ( (string) $old !== (string) $new ) {
			self::log( 'SimpleCoreUpdatesLogger', 'core_db_version_updated', 'info', array( 'prev_version' => (string) $old, 'new_version' => (string) $new ) );
		}
	}

	public static function core_major_setting( $option, $new, $old ) {
		self::core_major_setting_single( $old, $new );
	}

	public static function core_major_setting_single( $old, $new ) {
		if ( $old !== $new ) {
			self::log( 'SimpleCoreUpdatesLogger', 'enabled' === $new ? 'core_major_auto_updates_setting_enabled' : 'core_major_auto_updates_setting_disabled', 'info', array() );
		}
	}

	/** What updates were already said to be available, so each new version is said once (one option, not loaded on page views). */
	private static function seen( $key, $value = null ) {
		$seen = get_option( 'doctorx_hardening_activity_updates_seen', array() );
		$seen = is_array( $seen ) ? $seen : array();
		if ( null === $value ) {
			return isset( $seen[ $key ] ) ? (string) $seen[ $key ] : '';
		}
		$seen[ $key ] = (string) $value;
		update_option( 'doctorx_hardening_activity_updates_seen', $seen, false );
		return $value;
	}

	/**
	 * WordPress saved one of its update checks: record what became available.
	 *
	 * @param string $name  Site transient name.
	 * @param mixed  $value Its value.
	 */
	public static function updates_saved( $name, $value ) {
		if ( 'update_core' === $name ) {
			self::updates_core( $value );
		} elseif ( 'update_plugins' === $name ) {
			self::updates_plugins( $value );
		} elseif ( 'update_themes' === $name ) {
			self::updates_themes( $value );
		}
	}

	public static function updates_core( $updates ) {
		if ( ! is_object( $updates ) || empty( $updates->updates[0] ) || empty( $updates->updates[0]->current ) || ! isset( $updates->updates[0]->response ) || 'upgrade' !== $updates->updates[0]->response ) {
			return;
		}
		$new = (string) $updates->updates[0]->current;
		if ( self::seen( 'core' ) === $new ) {
			return;
		}
		self::seen( 'core', $new );
		self::log( 'AvailableUpdatesLogger', 'core_update_available', 'notice', array( '_initiator' => 'wp', 'wp_core_current_version' => (string) $GLOBALS['wp_version'], 'wp_core_new_version' => $new ) );
	}

	public static function updates_plugins( $updates ) {
		if ( ! is_object( $updates ) || empty( $updates->response ) || ! is_array( $updates->response ) ) {
			return;
		}
		foreach ( $updates->response as $file => $info ) {
			$info = (object) $info;
			$new  = isset( $info->new_version ) ? (string) $info->new_version : '';
			if ( '' === $new || self::seen( 'plugin:' . $file ) === $new ) {
				continue;
			}
			self::seen( 'plugin:' . $file, $new );
			$ctx = self::plugin_ctx( $file );
			self::log( 'AvailableUpdatesLogger', 'plugin_update_available', 'notice', array( '_initiator' => 'wp', 'plugin_name' => $ctx['plugin_name'], 'plugin_slug' => $ctx['plugin_slug'], 'plugin_current_version' => $ctx['plugin_version'], 'plugin_new_version' => $new, '_object_type' => 'plugin', '_object_name' => $ctx['plugin_name'] ) );
		}
	}

	public static function updates_themes( $updates ) {
		if ( ! is_object( $updates ) || empty( $updates->response ) || ! is_array( $updates->response ) ) {
			return;
		}
		foreach ( $updates->response as $slug => $info ) {
			$info = (array) $info;
			$new  = isset( $info['new_version'] ) ? (string) $info['new_version'] : '';
			if ( '' === $new || self::seen( 'theme:' . $slug ) === $new ) {
				continue;
			}
			self::seen( 'theme:' . $slug, $new );
			$t = wp_get_theme( (string) $slug );
			self::log( 'AvailableUpdatesLogger', 'theme_update_available', 'notice', array( '_initiator' => 'wp', 'theme_name' => $t->get( 'Name' ), 'theme_current_version' => $t->get( 'Version' ), 'theme_new_version' => $new, '_object_type' => 'theme', '_object_name' => $t->get( 'Name' ) ) );
		}
	}

	/**
	 * The built-in file editor saved a file (recorded before WordPress writes it, as Simple History does).
	 *
	 * This runs on wp_ajax_edit-theme-plugin-file before WordPress's own handler. So the editor's own checks come
	 * first, in WordPress's own order (wp_edit_theme_plugin_file(): a plugin first, then a theme): the capability
	 * and the nonce WordPress made for that very file. A forged request, a nonce for another file, or a person who
	 * may not edit files records nothing. WordPress checks again next.
	 */
	public static function file_edited() {
		if ( ! isset( $_POST['nonce'], $_POST['file'], $_POST['newcontent'] ) ) {
			return;
		}
		$nonce = sanitize_text_field( wp_unslash( (string) $_POST['nonce'] ) );
		$file  = sanitize_text_field( wp_unslash( (string) $_POST['file'] ) );
		if ( '' === $file || 0 !== validate_file( $file ) ) {
			return;
		}
		if ( ! empty( $_POST['plugin'] ) ) {
			if ( ! current_user_can( 'edit_plugins' ) || ! wp_verify_nonce( $nonce, 'edit-plugin_' . $file ) ) {
				return;
			}
			$ctx = self::plugin_ctx( sanitize_text_field( wp_unslash( (string) $_POST['plugin'] ) ) );
			self::log( 'FileEditsLogger', 'plugin_file_edited', 'info', array( 'file_name' => $file, 'plugin_name' => $ctx['plugin_name'] ) );
			return;
		}
		if ( empty( $_POST['theme'] ) ) {
			return;
		}
		$stylesheet = sanitize_text_field( wp_unslash( (string) $_POST['theme'] ) );
		if ( ! current_user_can( 'edit_themes' ) || ! wp_verify_nonce( $nonce, 'edit-theme_' . $stylesheet . '_' . $file ) ) {
			return;
		}
		$t = wp_get_theme( $stylesheet );
		self::log( 'FileEditsLogger', 'theme_file_edited', 'info', array( 'file_name' => $file, 'theme_name' => $t->get( 'Name' ), 'theme_stylesheet' => $t->get_stylesheet() ) );
	}

	/* ------------------------------------------------------------------ terms and menus */

	private static function skip_tax( $taxonomy ) {
		return in_array( (string) $taxonomy, array( 'nav_menu', 'wp_theme', 'wp_template_part_area' ), true ); // Menus have their own events; the other two are the site editor's bookkeeping.
	}

	public static function term_created( $term_id, $tt_id = 0, $taxonomy = '' ) {
		if ( self::skip_tax( $taxonomy ) ) {
			return;
		}
		$t = get_term( (int) $term_id, (string) $taxonomy );
		if ( ! $t instanceof WP_Term ) {
			return;
		}
		self::log( 'SimpleCategoriesLogger', 'created_term', 'info', array( 'term_id' => (int) $t->term_id, 'term_name' => $t->name, 'term_taxonomy' => $t->taxonomy, 'term_slug' => $t->slug, 'term_description' => $t->description, 'term_parent' => (int) $t->parent, '_object_type' => 'term', '_object_id' => (int) $t->term_id, '_object_name' => $t->name ) );
	}

	public static function term_before_edit( $term_id, $taxonomy = '' ) {
		$t = get_term( (int) $term_id, (string) $taxonomy );
		if ( $t instanceof WP_Term ) {
			self::$terms[ (int) $term_id ] = clone $t;
		}
	}

	public static function term_edited( $term_id, $tt_id = 0, $taxonomy = '' ) {
		if ( self::skip_tax( $taxonomy ) ) {
			return;
		}
		$t    = get_term( (int) $term_id, (string) $taxonomy );
		$from = isset( self::$terms[ (int) $term_id ] ) ? self::$terms[ (int) $term_id ] : null;
		if ( ! $t instanceof WP_Term ) {
			return;
		}
		if ( $from && $from->name === $t->name && $from->slug === $t->slug && $from->description === $t->description && (int) $from->parent === (int) $t->parent ) {
			return; // Saved without a change (or only its count moved).
		}
		self::log(
			'SimpleCategoriesLogger',
			'edited_term',
			'info',
			array(
				'term_id'             => (int) $t->term_id,
				'from_term_name'      => $from ? $from->name : '',
				'from_term_taxonomy'  => $from ? $from->taxonomy : '',
				'from_term_slug'      => $from ? $from->slug : '',
				'from_term_description' => $from ? $from->description : '',
				'to_term_name'        => $t->name,
				'to_term_taxonomy'    => $t->taxonomy,
				'to_term_slug'        => $t->slug,
				'to_term_description' => $t->description,
				'_object_type'        => 'term',
				'_object_id'          => (int) $t->term_id,
				'_object_name'        => $t->name,
			)
		);
	}

	public static function term_before_delete( $term_id, $taxonomy = '' ) {
		$t = get_term( (int) $term_id, (string) $taxonomy );
		if ( $t instanceof WP_Term ) {
			self::$terms[ 'del' . (int) $term_id ] = clone $t;
		}
	}

	public static function term_deleted( $term_id, $tt_id = 0, $taxonomy = '', $deleted = null ) {
		$t = $deleted instanceof WP_Term ? $deleted : ( isset( self::$terms[ 'del' . (int) $term_id ] ) ? self::$terms[ 'del' . (int) $term_id ] : null );
		if ( ! $t ) {
			return;
		}
		if ( 'nav_menu' === $taxonomy ) {
			return; // menu_deleted() says it.
		}
		self::log( 'SimpleCategoriesLogger', 'deleted_term', 'info', array( 'term_id' => (int) $term_id, 'term_name' => $t->name, 'term_taxonomy' => (string) $taxonomy, 'term_slug' => $t->slug, '_object_type' => 'term', '_object_id' => (int) $term_id, '_object_name' => $t->name ) );
	}

	public static function menu_created( $menu_id, $data = array() ) {
		$name = isset( $data['menu-name'] ) ? (string) $data['menu-name'] : '';
		self::log( 'SimpleMenuLogger', 'created_menu', 'info', array( 'term_id' => (int) $menu_id, 'menu_id' => (int) $menu_id, 'menu_name' => $name, '_object_type' => 'menu', '_object_id' => (int) $menu_id, '_object_name' => $name ) );
	}

	public static function menu_edited( $menu_id, $data = array() ) {
		static $done = array();
		if ( isset( $done[ (int) $menu_id ] ) ) {
			return;
		}
		$done[ (int) $menu_id ] = 1;
		$menu                   = wp_get_nav_menu_object( (int) $menu_id );
		$name                   = $menu ? $menu->name : ( isset( $data['menu-name'] ) ? (string) $data['menu-name'] : '' );
		self::log( 'SimpleMenuLogger', 'edited_menu', 'info', array( 'menu_id' => (int) $menu_id, 'menu_name' => $name, '_object_type' => 'menu', '_object_id' => (int) $menu_id, '_object_name' => $name ) );
	}

	public static function menu_deleted( $term_id ) {
		$t    = isset( self::$terms[ 'del' . (int) $term_id ] ) ? self::$terms[ 'del' . (int) $term_id ] : null;
		$name = $t ? $t->name : '';
		self::log( 'SimpleMenuLogger', 'deleted_menu', 'info', array( 'menu_term_id' => (int) $term_id, 'menu_name' => $name, '_object_type' => 'menu', '_object_id' => (int) $term_id, '_object_name' => $name ) );
	}

	public static function menu_locations( $old, $new ) {
		$o = is_array( $old ) && isset( $old['nav_menu_locations'] ) ? (array) $old['nav_menu_locations'] : array();
		$n = is_array( $new ) && isset( $new['nav_menu_locations'] ) ? (array) $new['nav_menu_locations'] : array();
		if ( $o != $n ) { // phpcs:ignore Universal.Operators.StrictComparisons -- order of keys does not matter.
			self::log( 'SimpleMenuLogger', 'edited_menu_locations', 'info', array( 'menu_locations' => wp_json_encode( $n ), 'prev_menu_locations' => wp_json_encode( $o ) ) );
		}
	}

	/* ------------------------------------------------------------------ settings, roles, health, privacy */

	/** The settings screens of WordPress and the options each one saves (Simple History's list). */
	const OPTION_PAGES = array(
		'general'    => array( 'blogname', 'blogdescription', 'siteurl', 'home', 'admin_email', 'new_admin_email', 'users_can_register', 'default_role', 'timezone_string', 'gmt_offset', 'date_format', 'time_format', 'start_of_week', 'WPLANG' ),
		'writing'    => array( 'default_category', 'default_post_format', 'mailserver_url', 'mailserver_port', 'mailserver_login', 'mailserver_pass', 'default_email_category', 'ping_sites', 'use_balanceTags', 'use_smilies' ),
		'reading'    => array( 'show_on_front', 'page_on_front', 'page_for_posts', 'posts_per_page', 'posts_per_rss', 'rss_use_excerpt', 'blog_public' ),
		'discussion' => array( 'default_pingback_flag', 'default_ping_status', 'default_comment_status', 'require_name_email', 'comment_registration', 'close_comments_for_old_posts', 'close_comments_days_old', 'show_comments_cookies_opt_in', 'thread_comments', 'thread_comments_depth', 'page_comments', 'comments_per_page', 'default_comments_page', 'comment_order', 'comments_notify', 'moderation_notify', 'comment_moderation', 'comment_previously_approved', 'comment_max_links', 'moderation_keys', 'disallowed_keys', 'show_avatars', 'avatar_rating', 'avatar_default' ),
		'media'      => array( 'thumbnail_size_w', 'thumbnail_size_h', 'thumbnail_crop', 'medium_size_w', 'medium_size_h', 'large_size_w', 'large_size_h', 'uploads_use_yearmonth_folders' ),
		'permalink'  => array( 'permalink_structure', 'category_base', 'tag_base' ),
		'privacy'    => array( 'wp_page_for_privacy_policy' ),
	);

	public static function option_updated( $option, $old, $new ) {
		global $pagenow;
		if ( 'options.php' === $pagenow ) {
			// The settings screen is read only with that screen's own nonce (the one options.php checked before saving).
			$page = isset( $_POST['option_page'] ) ? sanitize_key( wp_unslash( (string) $_POST['option_page'] ) ) : '';
			if ( '' === $page || ! isset( $_POST['_wpnonce'] ) || ! current_user_can( 'manage_options' ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), $page . '-options' ) ) {
				return;
			}
		} elseif ( 'options-permalink.php' === $pagenow ) {
			$page = 'permalink';
		} else {
			return; // Only the settings screens' own saves, as Simple History: options other code changes are not recorded here.
		}
		if ( ! isset( self::OPTION_PAGES[ $page ] ) || ! in_array( (string) $option, self::OPTION_PAGES[ $page ], true ) ) {
			return;
		}
		$secret = 'mailserver_pass' === $option;
		self::log(
			'SimpleOptionsLogger',
			'option_updated',
			'info',
			array(
				'option'       => (string) $option,
				'old_value'    => $secret ? '***' : ( is_scalar( $old ) ? mb_substr( (string) $old, 0, 2000 ) : wp_json_encode( $old ) ),
				'new_value'    => $secret ? '***' : ( is_scalar( $new ) ? mb_substr( (string) $new, 0, 2000 ) : wp_json_encode( $new ) ),
				'option_page'  => $page,
				'_object_type' => 'option',
				'_object_name' => (string) $option,
			)
		);
	}

	public static function roles_changed( $old, $new ) {
		$old = is_array( $old ) ? $old : array();
		$new = is_array( $new ) ? $new : array();
		foreach ( array_diff_key( $new, $old ) as $slug => $r ) {
			self::log( 'SimpleRoleCapabilityLogger', 'role_created', 'info', array( 'role_slug' => (string) $slug, 'role_name' => isset( $r['name'] ) ? (string) $r['name'] : '', 'cap_count' => isset( $r['capabilities'] ) ? count( array_filter( (array) $r['capabilities'] ) ) : 0 ) );
		}
		foreach ( array_diff_key( $old, $new ) as $slug => $r ) {
			self::log( 'SimpleRoleCapabilityLogger', 'role_deleted', 'notice', array( 'role_slug' => (string) $slug, 'role_name' => isset( $r['name'] ) ? (string) $r['name'] : '' ) );
		}
		foreach ( array_intersect_key( $new, $old ) as $slug => $r ) {
			$o     = $old[ $slug ];
			$ocaps = array_keys( array_filter( isset( $o['capabilities'] ) ? (array) $o['capabilities'] : array() ) );
			$ncaps = array_keys( array_filter( isset( $r['capabilities'] ) ? (array) $r['capabilities'] : array() ) );
			$added = array_diff( $ncaps, $ocaps );
			$gone  = array_diff( $ocaps, $ncaps );
			if ( $added ) {
				self::log( 'SimpleRoleCapabilityLogger', 'role_caps_added', 'notice', array( 'role_slug' => (string) $slug, 'role_name' => (string) $r['name'], 'cap_count' => count( $added ), 'capabilities' => implode( ', ', $added ) ) );
			}
			if ( $gone ) {
				self::log( 'SimpleRoleCapabilityLogger', 'role_caps_removed', 'notice', array( 'role_slug' => (string) $slug, 'role_name' => (string) $r['name'], 'cap_count' => count( $gone ), 'capabilities' => implode( ', ', $gone ) ) );
			}
			if ( isset( $o['name'], $r['name'] ) && $o['name'] !== $r['name'] ) {
				self::log( 'SimpleRoleCapabilityLogger', 'role_display_name_changed', 'info', array( 'role_slug' => (string) $slug, 'old_name' => (string) $o['name'], 'new_name' => (string) $r['name'] ) );
			}
		}
	}

	/**
	 * A Site Health test ran: record when an issue appears, goes away or changes its weight. What each test said
	 * last is kept in one option (not loaded on page views).
	 *
	 * @param array $result The test's result.
	 * @return array
	 */
	public static function site_health( $result ) {
		if ( ! is_array( $result ) || empty( $result['test'] ) || empty( $result['status'] ) ) {
			return $result;
		}
		$test   = (string) $result['test'];
		$status = (string) $result['status'];
		$known  = get_option( 'doctorx_hardening_activity_health', array() );
		$known  = is_array( $known ) ? $known : array();
		$prev   = isset( $known[ $test ] ) ? (string) $known[ $test ] : '';
		if ( $prev === $status ) {
			return $result;
		}
		$known[ $test ] = $status;
		update_option( 'doctorx_hardening_activity_health', $known, false );
		$ctx = array(
			'_initiator'                 => 'wp',
			'site_health_test'           => $test,
			'site_health_label'          => isset( $result['label'] ) ? wp_strip_all_tags( (string) $result['label'] ) : $test,
			'site_health_status'         => $status,
			'site_health_previous_status' => $prev,
			'site_health_badge_label'    => isset( $result['badge']['label'] ) ? (string) $result['badge']['label'] : '',
		);
		if ( 'good' === $status ) {
			if ( '' !== $prev ) {
				self::log( 'SiteHealthLogger', 'site_health_issue_resolved', 'info', $ctx );
			}
		} elseif ( '' === $prev || 'good' === $prev ) {
			self::log( 'SiteHealthLogger', 'site_health_issue_detected', 'critical' === $status ? 'warning' : 'notice', $ctx );
		} else {
			self::log( 'SiteHealthLogger', 'site_health_issue_changed', 'notice', $ctx );
		}
		return $result;
	}

	public static function exported( $args ) {
		$args = (array) $args;
		self::log( 'SimpleExportLogger', 'created_export', 'info', array( 'export_content' => isset( $args['content'] ) ? (string) $args['content'] : 'all', 'export_args' => wp_json_encode( $args ) ) );
	}

	public static function privacy_page( $old, $new ) {
		if ( (int) $old === (int) $new || ! (int) $new ) {
			return;
		}
		$p = get_post( (int) $new );
		self::log( 'SH_Privacy_Logger', 'privacy_page_set', 'info', array( 'new_post_id' => (int) $new, 'new_post_title' => $p ? $p->post_title : '', 'prev_post_id' => (int) $old ) );
	}

	public static function privacy_request( $post_id, $post, $update ) {
		if ( $update || ! $post instanceof WP_Post ) {
			return;
		}
		$key = 'remove_personal_data' === $post->post_name ? 'data_erasure_request_added' : 'privacy_data_export_requested';
		self::log( 'SH_Privacy_Logger', $key, 'info', array( 'user_email' => $post->post_title, 'request_id' => (int) $post_id ) );
	}

	public static function privacy_confirmed( $request_id ) {
		$r = function_exists( 'wp_get_user_request' ) ? wp_get_user_request( (int) $request_id ) : false;
		if ( ! $r ) {
			return;
		}
		$key = 'remove_personal_data' === $r->action_name ? 'data_erasure_request_confirmed' : 'privacy_data_export_request_confirmed';
		self::log( 'SH_Privacy_Logger', $key, 'info', array( '_initiator' => 'web_user', 'user_email' => $r->email, 'request_id' => (int) $request_id ) );
	}

	public static function privacy_file( $archive_pathname, $archive_url = '', $html = '', $request_id = 0, $json = '' ) {
		$r = function_exists( 'wp_get_user_request' ) ? wp_get_user_request( (int) $request_id ) : false;
		self::log( 'SH_Privacy_Logger', 'privacy_data_export_admin_downloaded', 'info', array( 'user_email' => $r ? $r->email : '', 'request_id' => (int) $request_id ) );
	}

	public static function privacy_erased( $request_id ) {
		$r = function_exists( 'wp_get_user_request' ) ? wp_get_user_request( (int) $request_id ) : false;
		self::log( 'SH_Privacy_Logger', 'data_erasure_erasure_erased', 'notice', array( 'user_email' => $r ? $r->email : '', 'request_id' => (int) $request_id ) );
	}

	/* ------------------------------------------------------------------ comments and notes */

	private static function comment_ctx( $c ) {
		$post = get_post( (int) $c->comment_post_ID );
		$type = '' === (string) $c->comment_type ? 'comment' : (string) $c->comment_type;
		return array(
			'comment_ID'           => (int) $c->comment_ID,
			'comment_author'       => (string) $c->comment_author,
			'comment_author_email' => (string) $c->comment_author_email,
			'comment_author_url'   => (string) $c->comment_author_url,
			'comment_author_IP'    => (string) $c->comment_author_IP,
			'comment_content'      => mb_substr( (string) $c->comment_content, 0, 5000 ),
			'comment_approved'     => (string) $c->comment_approved,
			'comment_agent'        => mb_substr( (string) $c->comment_agent, 0, 255 ),
			'comment_type'         => $type,
			'comment_parent'       => (int) $c->comment_parent,
			'comment_post_ID'      => (int) $c->comment_post_ID,
			'comment_post_title'   => $post ? $post->post_title : '',
			'comment_post_type'    => $post ? $post->post_type : '',
			'post_type'            => $post ? $post->post_type : '',
			'post_title'           => $post ? $post->post_title : '',
			'_object_type'         => 'comment',
			'_object_id'           => (int) $c->comment_ID,
			'_object_name'         => $post ? $post->post_title : '',
		);
	}

	/** comment, trackback, pingback or note; '' for kinds the record leaves out (order notes and the like). */
	private static function comment_kind( $c ) {
		$t = '' === (string) $c->comment_type ? 'comment' : (string) $c->comment_type;
		return in_array( $t, array( 'comment', 'trackback', 'pingback', 'note' ), true ) ? $t : '';
	}

	public static function comment_added( $id, $approved = 0 ) {
		$c = get_comment( (int) $id );
		if ( ! $c || 'spam' === $approved ) {
			return;
		}
		$kind = self::comment_kind( $c );
		if ( '' === $kind ) {
			return;
		}
		$ctx = self::comment_ctx( $c );
		if ( 'note' === $kind ) {
			self::log( 'NotesLogger', $c->comment_parent ? 'note_reply_added' : 'note_added', 'info', $ctx );
			return;
		}
		$user = (int) $c->user_id > 0;
		if ( ! $user ) {
			$ctx['_initiator'] = 'web_user';
		}
		self::log( 'SimpleCommentsLogger', ( $user ? 'user_' : 'anon_' ) . $kind . '_added', 'info', $ctx );
	}

	public static function comment_status( $new, $old, $c ) {
		if ( ! $c instanceof WP_Comment || $new === $old ) {
			return;
		}
		$kind = self::comment_kind( $c );
		if ( '' === $kind ) {
			return;
		}
		$ctx = self::comment_ctx( $c );
		if ( 'note' === $kind ) {
			return;
		}
		$map = array( 'approved' => 'approve', 'unapproved' => 'hold', 'spam' => 'spam', 'trash' => 'trash' );
		if ( 'trash' === $old && 'trash' !== $new ) {
			self::log( 'SimpleCommentsLogger', $kind . '_untrashed', 'info', $ctx );
			return;
		}
		if ( isset( $map[ $new ] ) ) {
			self::log( 'SimpleCommentsLogger', $kind . '_status_' . $map[ $new ], 'info', $ctx );
		}
	}

	public static function comment_edited( $id ) {
		$c = get_comment( (int) $id );
		if ( ! $c ) {
			return;
		}
		$kind = self::comment_kind( $c );
		if ( '' === $kind ) {
			return;
		}
		self::log( 'note' === $kind ? 'NotesLogger' : 'SimpleCommentsLogger', 'note' === $kind ? 'note_edited' : $kind . '_edited', 'info', self::comment_ctx( $c ) );
	}

	public static function comment_deleted( $id, $c = null ) {
		$c = $c instanceof WP_Comment ? $c : get_comment( (int) $id );
		if ( ! $c ) {
			return;
		}
		$kind = self::comment_kind( $c );
		if ( '' === $kind ) {
			return;
		}
		self::log( 'note' === $kind ? 'NotesLogger' : 'SimpleCommentsLogger', 'note' === $kind ? 'note_deleted' : $kind . '_deleted', 'info', self::comment_ctx( $c ) );
	}

	/** An email WordPress could not send: the first 20 in a request one by one, the rest as one count. */
	public static function mail_failed( $error ) {
		++self::$mail_failures;
		if ( self::$mail_failures > 20 ) {
			if ( 21 === self::$mail_failures ) {
				add_action(
					'shutdown',
					static function () {
						DoctorX_Hardening_Activity::log( 'MailFailureLogger', 'mail_send_failures_skipped', 'warning', array( 'mail_skipped_count' => self::$mail_failures - 20 ) );
					}
				);
			}
			return;
		}
		$data = is_wp_error( $error ) ? (array) $error->get_error_data() : array();
		$to   = isset( $data['to'] ) ? implode( ', ', array_map( array( __CLASS__, 'mask_email' ), (array) $data['to'] ) ) : '';
		self::log( 'MailFailureLogger', 'mail_send_failed', 'error', array( 'mail_error' => is_wp_error( $error ) ? mb_substr( wp_strip_all_tags( $error->get_error_message() ), 0, 500 ) : '', 'mail_to' => $to, 'mail_subject' => isset( $data['subject'] ) ? mb_substr( (string) $data['subject'], 0, 200 ) : '' ) );
	}

	/** jay@example.com → j***@example.com */
	public static function mask_email( $email ) {
		$email = (string) $email;
		$at    = strpos( $email, '@' );
		return false === $at ? '***' : substr( $email, 0, 1 ) . '***' . substr( $email, $at );
	}
}
