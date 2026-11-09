<?php
/**
 * What other plugins do (Simple History's built-in third-party loggers, its WooCommerce Logger add-on, and loggers
 * of our own for Gravity Forms, WPForms and Elementor), and Simple History's "Debug and Monitor" add-on (emails
 * sent, HTTP requests, scheduled jobs that ran, REST API requests).
 *
 * The plugin loggers are hooked only when "plugin_loggers" is on, and each one only when its plugin is there.
 * Debug and monitor parts are hooked only when chosen. Keys and wording follow Simple History where it has them
 * (includes/activity-messages.php), so imported events and ours read alike.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Plugins {

	/** @var array Values kept before a change (ACF fields, Limit Login Attempts options, Redirection items). */
	private static $before = array();

	/**
	 * @param array $s Settings.
	 */
	public static function init( array $s ) {
		if ( ! empty( $s['plugin_loggers'] ) ) {
			// Plugins load after this one in any order: look for them once all are loaded.
			if ( did_action( 'plugins_loaded' ) ) {
				self::plugins();
			} else {
				add_action( 'plugins_loaded', array( __CLASS__, 'plugins' ), 20 );
			}
		}
		$m = array_flip( (array) $s['monitor'] );
		if ( isset( $m['mail'] ) ) {
			add_action( 'wp_mail_succeeded', array( __CLASS__, 'mail_sent' ) );
		}
		if ( isset( $m['http'] ) ) {
			add_action( 'http_api_debug', array( __CLASS__, 'http_done' ), 10, 5 );
		}
		if ( isset( $m['cron'] ) ) {
			add_filter( 'pre_unschedule_event', array( __CLASS__, 'cron_ran' ), 10, 3 );
		}
		if ( isset( $m['rest'] ) ) {
			add_filter( 'rest_post_dispatch', array( __CLASS__, 'rest_done' ), 999, 3 );
		}
	}

	/** Shortcut. */
	private static function log( $logger, $key, $level, array $ctx ) {
		return DoctorX_Hardening_Activity::log( $logger, $key, $level, $ctx );
	}

	/** @return string[] The plugins found (for the settings screen). */
	public static function present() {
		$found = array();
		$map   = array(
			'Plugin_ACF'                     => defined( 'ACF' ) || class_exists( 'ACF', false ),
			'Plugin_BeaverBuilder'           => class_exists( 'FLBuilder', false ),
			'Plugin_DuplicatePost'           => defined( 'DUPLICATE_POST_CURRENT_VERSION' ) || function_exists( 'duplicate_post_plugin_activation' ),
			'PluginEnableMediaReplaceLogger' => defined( 'EMR_VERSION' ) || class_exists( 'EnableMediaReplace\\EnableMediaReplacePlugin', false ),
			'SH_Jetpack_Logger'              => class_exists( 'Jetpack', false ),
			'Plugin_LimitLoginAttempts'      => function_exists( 'limit_login_setup' ) || class_exists( 'Limit_Login_Attempts', false ) || defined( 'LLA_PLUGIN_URL' ),
			'Plugin_Redirection'             => class_exists( 'Red_Item', false ) || defined( 'REDIRECTION_VERSION' ),
			'PluginUserSwitchingLogger'      => class_exists( 'user_switching', false ),
			'PluginWPCrontrolLogger'         => defined( 'WP_CRONTROL_VERSION' ) || function_exists( 'Crontrol\\init_hooks' ),
			'PluginWPAILogger'               => defined( 'WPAI_VERSION' ) || defined( 'WP_AI_VERSION' ) || function_exists( 'wpai_get_features' ),
			'ConnectorsLogger'               => function_exists( 'wp_get_connectors' ),
			'WooCommerceLogger'              => class_exists( 'WooCommerce', false ),
			'GravityFormsLogger'             => class_exists( 'GFForms', false ),
			'WPFormsLogger'                  => function_exists( 'wpforms' ) || defined( 'WPFORMS_VERSION' ),
			'ElementorLogger'                => defined( 'ELEMENTOR_VERSION' ),
		);
		foreach ( $map as $logger => $there ) {
			if ( $there ) {
				$found[] = $logger;
			}
		}
		return $found;
	}

	/** Hook the loggers of the plugins that are here. */
	public static function plugins() {
		$p = array_flip( self::present() );
		if ( isset( $p['Plugin_ACF'] ) ) {
			add_action( 'acf/update_field_group', array( __CLASS__, 'acf_group' ), 10, 1 );
			add_action( 'acf/save_post', array( __CLASS__, 'acf_before' ), 5, 1 );
			add_action( 'acf/save_post', array( __CLASS__, 'acf_after' ), 20, 1 );
		}
		if ( isset( $p['Plugin_BeaverBuilder'] ) ) {
			add_action( 'fl_builder_after_save_layout', array( __CLASS__, 'fl_layout' ), 10, 4 );
			add_action( 'fl_builder_after_save_user_template', array( __CLASS__, 'fl_template' ), 10, 1 );
			add_action( 'fl_builder_after_save_draft', array( __CLASS__, 'fl_draft' ), 10, 2 );
			add_action( 'fl_builder_admin_settings_save', array( __CLASS__, 'fl_admin' ) );
			// Beaver Builder saves its settings only after its own nonce check: a setting of its own that changes in
			// the same request is the sign that a save happened (nothing is read from the request).
			add_action( 'updated_option', array( __CLASS__, 'fl_option' ), 10, 1 );
			add_action( 'added_option', array( __CLASS__, 'fl_option' ), 10, 1 );
			add_action( 'update_site_option', array( __CLASS__, 'fl_option' ), 10, 1 );
			add_action( 'add_site_option', array( __CLASS__, 'fl_option' ), 10, 1 );
		}
		if ( isset( $p['Plugin_DuplicatePost'] ) ) {
			add_action( 'duplicate_post_after_duplicated', array( __CLASS__, 'duplicated' ), 10, 3 );
			// The old hooks only for versions before 4.6: from 4.6 they are deprecated, and listening to them makes
			// WordPress raise a "deprecated hook" notice at every copy (review 2, with Duplicate Post 4.7).
			if ( ! defined( 'DUPLICATE_POST_CURRENT_VERSION' ) || version_compare( (string) DUPLICATE_POST_CURRENT_VERSION, '4.6', '<' ) ) {
				add_action( 'dp_duplicate_post', array( __CLASS__, 'duplicated_old' ), 100, 2 );
				add_action( 'dp_duplicate_page', array( __CLASS__, 'duplicated_old' ), 100, 2 );
			}
		}
		if ( isset( $p['PluginEnableMediaReplaceLogger'] ) ) {
			add_action( 'enable-media-replace-upload-done', array( __CLASS__, 'emr_done' ), 10, 3 );
		}
		if ( isset( $p['SH_Jetpack_Logger'] ) ) {
			add_action( 'jetpack_activate_module', array( __CLASS__, 'jetpack_on' ), 10, 1 );
			add_action( 'jetpack_deactivate_module', array( __CLASS__, 'jetpack_off' ), 10, 1 );
		}
		if ( isset( $p['Plugin_LimitLoginAttempts'] ) ) {
			add_action( 'update_option_limit_login_lockouts_total', array( __CLASS__, 'lla_total' ), 10, 2 );
			// The first lockout ever is ADDED (Limit Login Attempts Reloaded: Config::add), and a network-wide setup keeps
			// it as a site option (review 2: with the real plugin, the first lockout was not recorded).
			add_action( 'add_option_limit_login_lockouts_total', array( __CLASS__, 'lla_total_added' ), 10, 2 );
			add_action( 'add_site_option_limit_login_lockouts_total', array( __CLASS__, 'lla_total_added' ), 10, 2 );
			add_action( 'update_site_option_limit_login_lockouts_total', array( __CLASS__, 'lla_total_site' ), 10, 3 );
			add_action( 'update_option_limit_login_logged', array( __CLASS__, 'lla_logged' ), 10, 2 );
			add_action( 'update_option_limit_login_lockouts', array( __CLASS__, 'lla_lockouts' ), 10, 2 );
			add_action( 'updated_option', array( __CLASS__, 'lla_options' ), 10, 3 );
			add_action( 'added_option', array( __CLASS__, 'lla_options' ), 10, 2 ); // A setting saved for the first time is added.
		}
		if ( isset( $p['Plugin_Redirection'] ) ) {
			add_filter( 'rest_request_after_callbacks', array( __CLASS__, 'redirection_rest' ), 10, 3 );
		}
		if ( isset( $p['PluginUserSwitchingLogger'] ) ) {
			add_action( 'switch_to_user', array( __CLASS__, 'us_to' ), 10, 2 );
			add_action( 'switch_back_user', array( __CLASS__, 'us_back' ), 10, 2 );
			add_action( 'switch_off_user', array( __CLASS__, 'us_off' ), 10, 1 );
		}
		if ( isset( $p['PluginWPCrontrolLogger'] ) ) {
			foreach ( array( 'added_new_event', 'added_new_php_event', 'ran_event', 'deleted_event', 'deleted_all_with_hook', 'paused_hook', 'resumed_hook', 'edited_event', 'edited_php_event', 'added_new_schedule', 'deleted_schedule' ) as $a ) {
				add_action(
					'crontrol/' . $a,
					static function ( ...$args ) use ( $a ) {
						DoctorX_Hardening_Activity_Plugins::crontrol( $a, $args );
					},
					10,
					3
				);
			}
		}
		if ( isset( $p['PluginWPAILogger'] ) || isset( $p['ConnectorsLogger'] ) ) {
			add_action( 'added_option', array( __CLASS__, 'option_added' ), 10, 2 );
			add_action( 'updated_option', array( __CLASS__, 'option_changed' ), 10, 3 );
			add_action( 'delete_option', array( __CLASS__, 'option_before_delete' ), 10, 1 );
			add_action( 'deleted_option', array( __CLASS__, 'option_deleted' ), 10, 1 );
		}
		if ( isset( $p['WooCommerceLogger'] ) ) {
			add_action( 'woocommerce_process_shop_order_meta', array( __CLASS__, 'wc_order_edited' ), 99, 1 );
			add_action( 'woocommerce_order_status_changed', array( __CLASS__, 'wc_order_status' ), 10, 3 );
			add_action( 'woocommerce_new_product', array( __CLASS__, 'wc_product_new' ), 10, 1 );
			add_action( 'woocommerce_update_product', array( __CLASS__, 'wc_product_updated' ), 10, 1 );
			add_action( 'woocommerce_new_coupon', array( __CLASS__, 'wc_coupon_new' ), 10, 1 );
			add_action( 'woocommerce_update_coupon', array( __CLASS__, 'wc_coupon_updated' ), 10, 1 );
			add_action( 'woocommerce_delete_coupon', array( __CLASS__, 'wc_coupon_deleted' ), 10, 1 );
			add_action( 'woocommerce_settings_saved', array( __CLASS__, 'wc_settings' ) );
			add_action( 'woocommerce_save_account_details', array( __CLASS__, 'wc_account' ), 10, 1 );
		}
		if ( isset( $p['GravityFormsLogger'] ) ) {
			add_action( 'gform_after_save_form', array( __CLASS__, 'gf_saved' ), 10, 2 );
			add_action( 'gform_post_form_trashed', array( __CLASS__, 'gf_trashed' ), 10, 1 );
			add_action( 'gform_post_form_restored', array( __CLASS__, 'gf_restored' ), 10, 1 );
			add_action( 'gform_before_delete_form', array( __CLASS__, 'gf_deleted' ), 10, 1 );
			add_action( 'gform_post_form_activated', array( __CLASS__, 'gf_activated' ), 10, 1 );
			add_action( 'gform_post_form_deactivated', array( __CLASS__, 'gf_deactivated' ), 10, 1 );
			add_action( 'gform_after_update_entry', array( __CLASS__, 'gf_entry_updated' ), 10, 2 );
			add_action( 'gform_delete_entry', array( __CLASS__, 'gf_entry_deleted' ), 10, 1 );
		}
		if ( isset( $p['WPFormsLogger'] ) ) {
			add_action( 'wpforms_builder_save_form', array( __CLASS__, 'wpf_saved' ), 10, 2 );
			add_action( 'before_delete_post', array( __CLASS__, 'wpf_deleted' ), 10, 1 );
			add_action( 'wpforms_pro_admin_entries_edit_submit_completed', array( __CLASS__, 'wpf_entry_edited' ), 10, 4 );
			add_action( 'wpforms_pre_delete_entries', array( __CLASS__, 'wpf_entry_deleted' ), 10, 1 );
		}
		if ( isset( $p['ElementorLogger'] ) ) {
			add_action( 'elementor/document/after_save', array( __CLASS__, 'el_saved' ), 10, 2 );
			add_action( 'updated_option', array( __CLASS__, 'el_option' ), 10, 3 );
			add_action( 'added_option', array( __CLASS__, 'el_option' ), 10, 2 ); // A setting saved for the first time is added.
		}
	}

	/* ------------------------------------------------------------------ ACF */

	public static function acf_group( $group ) {
		if ( ! is_array( $group ) ) {
			return;
		}
		$fields = function_exists( 'acf_get_fields' ) ? (array) acf_get_fields( $group ) : array();
		self::log(
			'Plugin_ACF',
			'field_group_updated',
			'info',
			array(
				'field_group_title' => isset( $group['title'] ) ? (string) $group['title'] : '',
				'field_group_key'   => isset( $group['key'] ) ? (string) $group['key'] : '',
				'field_count'       => count( $fields ),
				'field_names'       => implode( ', ', array_slice( wp_list_pluck( $fields, 'name' ), 0, 50 ) ),
				'_object_type'      => 'acf-field-group',
				'_object_id'        => isset( $group['ID'] ) ? (int) $group['ID'] : 0,
				'_object_name'      => isset( $group['title'] ) ? (string) $group['title'] : '',
			)
		);
	}

	/** The custom fields of a post before ACF saves them. */
	public static function acf_before( $post_id ) {
		if ( is_numeric( $post_id ) && function_exists( 'get_field_objects' ) ) {
			self::$before[ 'acf' . $post_id ] = self::acf_values( $post_id );
		}
	}

	/** @return array name => [ label, value as text ] */
	private static function acf_values( $post_id ) {
		$out = array();
		foreach ( (array) get_field_objects( $post_id, false ) as $f ) {
			if ( is_array( $f ) && isset( $f['name'] ) ) {
				$v                  = isset( $f['value'] ) ? $f['value'] : '';
				$out[ $f['name'] ] = array( isset( $f['label'] ) ? (string) $f['label'] : $f['name'], is_scalar( $v ) || null === $v ? (string) $v : (string) wp_json_encode( $v ) );
			}
		}
		return $out;
	}

	public static function acf_after( $post_id ) {
		if ( ! is_numeric( $post_id ) || ! isset( self::$before[ 'acf' . $post_id ] ) ) {
			return;
		}
		$old = self::$before[ 'acf' . $post_id ];
		unset( self::$before[ 'acf' . $post_id ] );
		$new = self::acf_values( $post_id );
		$ctx = array();
		$n   = 0;
		foreach ( $new as $name => $f ) {
			$was = isset( $old[ $name ] ) ? $old[ $name ][1] : '';
			if ( $was !== $f[1] ) {
				++$n;
				$ctx[ 'acf_prev_' . $name ] = mb_substr( $was, 0, 300 );
				$ctx[ 'acf_new_' . $name ]  = mb_substr( $f[1], 0, 300 );
			}
		}
		if ( ! $n ) {
			return;
		}
		$post = get_post( (int) $post_id );
		self::log( 'Plugin_ACF', 'post_fields_updated', 'info', $ctx + array( 'field_count' => $n, 'post_type' => $post ? $post->post_type : '', 'post_title' => $post ? $post->post_title : '', 'post_id' => (int) $post_id, '_object_type' => $post ? $post->post_type : '', '_object_id' => (int) $post_id, '_object_name' => $post ? $post->post_title : '' ) );
	}

	/* ------------------------------------------------------------------ Beaver Builder (as Simple History) */

	public static function fl_layout( $post_id, $publish = false, $data = null, $settings = null ) {
		$post = get_post( (int) $post_id );
		if ( $post && $publish ) {
			self::log( 'Plugin_BeaverBuilder', 'layout_saved', 'notice', array( 'layout_name' => $post->post_name, 'post_id' => (int) $post_id, '_object_type' => $post->post_type, '_object_id' => (int) $post_id, '_object_name' => $post->post_title ) );
		}
	}

	public static function fl_template( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( $post ) {
			self::log( 'Plugin_BeaverBuilder', 'template_saved', 'info', array( 'layout_name' => $post->post_name, 'post_id' => (int) $post_id ) );
		}
	}

	public static function fl_draft( $post_id, $publish = false ) {
		$post = get_post( (int) $post_id );
		if ( $post ) {
			self::log( 'Plugin_BeaverBuilder', 'draft_saved', 'info', array( 'layout_name' => $post->post_name, 'post_id' => (int) $post_id ) );
		}
	}

	/** @var bool A Beaver Builder setting changed during this request. */
	private static $fl_changed = false;

	/** A setting was saved: is it one of Beaver Builder's own (their names start with _fl_builder_)? */
	public static function fl_option( $option ) {
		if ( 0 === strpos( (string) $option, '_fl_builder_' ) ) {
			self::$fl_changed = true;
		}
	}

	/** Beaver Builder's settings screen ran its save: recorded when one of its settings really changed. */
	public static function fl_admin() {
		if ( self::$fl_changed ) {
			self::$fl_changed = false;
			self::log( 'Plugin_BeaverBuilder', 'admin_saved', 'info', array() );
		}
	}

	/* ------------------------------------------------------------------ Duplicate Post */

	public static function duplicated( $new_post_id, $post = null, $status = '' ) {
		$new = get_post( (int) $new_post_id );
		if ( ! $new || ! $post instanceof WP_Post ) {
			return;
		}
		self::log( 'Plugin_DuplicatePost', 'post_duplicated', 'info', array( 'new_post_title' => $new->post_title, 'new_post_id' => (int) $new->ID, 'duplicated_post_title' => $post->post_title, 'duplicated_post_id' => (int) $post->ID, '_object_type' => $new->post_type, '_object_id' => (int) $new->ID, '_object_name' => $new->post_title ) );
	}

	/** Older Duplicate Post versions (dp_duplicate_post / dp_duplicate_page). */
	public static function duplicated_old( $new_post_id, $post = null ) {
		if ( did_action( 'duplicate_post_after_duplicated' ) ) {
			return;
		}
		self::duplicated( $new_post_id, $post );
	}

	/* ------------------------------------------------------------------ Enable Media Replace */

	public static function emr_done( $target_url, $source_url = '', $post_id = 0 ) {
		$post = get_post( (int) $post_id );
		self::log( 'PluginEnableMediaReplaceLogger', 'replaced_file', 'info', array( 'prev_attachment_title' => (string) wp_basename( (string) $source_url ), 'new_attachment_title' => (string) wp_basename( (string) $target_url ), 'new_attachment_url' => (string) $target_url, 'prev_attachment_url' => (string) $source_url, 'attachment_id' => (int) $post_id, '_object_type' => 'attachment', '_object_id' => (int) $post_id, '_object_name' => $post ? $post->post_title : '' ) );
	}

	/* ------------------------------------------------------------------ Jetpack */

	private static function jetpack_name( $slug ) {
		if ( class_exists( 'Jetpack', false ) && method_exists( 'Jetpack', 'get_module' ) ) {
			$m = Jetpack::get_module( $slug );
			if ( is_array( $m ) && ! empty( $m['name'] ) ) {
				return (string) $m['name'];
			}
		}
		return (string) $slug;
	}

	public static function jetpack_on( $slug ) {
		self::log( 'SH_Jetpack_Logger', 'module_activated', 'info', array( 'module_slug' => (string) $slug, 'module_name' => self::jetpack_name( $slug ) ) );
	}

	public static function jetpack_off( $slug ) {
		self::log( 'SH_Jetpack_Logger', 'module_deactivated', 'info', array( 'module_slug' => (string) $slug, 'module_name' => self::jetpack_name( $slug ) ) );
	}

	/* ------------------------------------------------------------------ Limit Login Attempts */

	public static function lla_total( $old, $new ) {
		if ( (int) $new > (int) $old ) {
			self::log( 'Plugin_LimitLoginAttempts', 'failed_login', 'warning', array( 'lockouts_total' => (int) $new, '_initiator' => 'web_user' ) );
		} elseif ( 0 === (int) $new && (int) $old > 0 ) {
			self::log( 'Plugin_LimitLoginAttempts', 'reseted_lockout_count', 'info', array() );
		}
	}

	/** The lockout count was added (the first lockout): as an update from 0. */
	public static function lla_total_added( $option, $value ) {
		self::lla_total( 0, $value );
	}

	/** The lockout count kept as a network (site) option. */
	public static function lla_total_site( $option, $value, $old = 0 ) {
		self::lla_total( $old, $value );
	}

	public static function lla_logged( $old, $new ) {
		if ( empty( $new ) && ! empty( $old ) && is_admin() ) {
			self::log( 'Plugin_LimitLoginAttempts', 'cleared_ip_log', 'info', array() );
		}
	}

	public static function lla_lockouts( $old, $new ) {
		if ( empty( $new ) && ! empty( $old ) && is_admin() ) {
			self::log( 'Plugin_LimitLoginAttempts', 'cleared_current_lockouts', 'info', array() );
		}
	}

	public static function lla_options( $option, $old = null, $new = null ) {
		static $done = false;
		if ( $done || ! is_admin() || 0 !== strpos( (string) $option, 'limit_login_' ) || in_array( $option, array( 'limit_login_lockouts_total', 'limit_login_logged', 'limit_login_lockouts', 'limit_login_retries', 'limit_login_retries_valid' ), true ) ) {
			return;
		}
		$done = true; // One event for one save of the settings screen.
		self::log( 'Plugin_LimitLoginAttempts', 'updated_options', 'info', array( 'option' => (string) $option ) );
	}

	/* ------------------------------------------------------------------ Redirection (its REST API, as Simple History) */

	public static function redirection_rest( $response, $handler, $request ) {
		// Routes in small letters: WordPress matches REST routes without regard to case, so /Redirection/V1/redirect
		// changes the same redirects.
		$route = $request instanceof WP_REST_Request ? strtolower( (string) $request->get_route() ) : '';
		if ( ! $request instanceof WP_REST_Request || is_wp_error( $response ) || 0 !== strpos( $route, '/redirection/v1/' ) || 'GET' === $request->get_method() ) {
			return $response;
		}
		$p     = $request->get_params();
		$items = isset( $p['items'] ) ? ( is_array( $p['items'] ) ? $p['items'] : explode( ',', (string) $p['items'] ) ) : array();
		$all   = isset( $p['global'] ) && $p['global'];
		if ( preg_match( '#^/redirection/v1/redirect/?$#', $route ) ) {
			self::log( 'Plugin_Redirection', 'redirection_redirection_added', 'info', array( 'source_url' => isset( $p['url'] ) ? (string) $p['url'] : '', 'target_url' => isset( $p['action_data']['url'] ) ? (string) $p['action_data']['url'] : '' ) );
		} elseif ( preg_match( '#^/redirection/v1/redirect/(\d+)$#', $route, $m ) ) {
			self::log( 'Plugin_Redirection', 'redirection_redirection_edited', 'info', array( 'redirection_id' => (int) $m[1], 'prev_source_url' => isset( $p['url'] ) ? (string) $p['url'] : '', 'new_source_url' => isset( $p['url'] ) ? (string) $p['url'] : '', 'new_target_url' => isset( $p['action_data']['url'] ) ? (string) $p['action_data']['url'] : '' ) );
		} elseif ( preg_match( '#^/redirection/v1/bulk/(redirect|group)/(enable|disable|delete|reset)$#', $route, $m ) ) {
			$what = 'redirect' === $m[1] ? 'redirection' : 'group';
			if ( 'reset' === $m[2] && 'redirection' === $what ) {
				self::log( 'Plugin_Redirection', 'redirection_redirection_reset_all', 'info', array() );
			} elseif ( 'reset' !== $m[2] ) {
				$verb = array( 'enable' => 'enabled', 'disable' => 'disabled', 'delete' => 'deleted' )[ $m[2] ];
				self::log( 'Plugin_Redirection', 'redirection_' . $what . '_' . $verb . ( $all ? '_all' : '' ), 'info', array( 'items' => implode( ',', array_map( 'intval', $items ) ), 'items_count' => count( $items ) ) );
			}
		} elseif ( preg_match( '#^/redirection/v1/group/?$#', $route ) ) {
			self::log( 'Plugin_Redirection', 'redirection_group_added', 'info', array( 'group_name' => isset( $p['name'] ) ? (string) $p['name'] : '' ) );
		} elseif ( preg_match( '#^/redirection/v1/group/(\d+)$#', $route, $m ) ) {
			self::log( 'Plugin_Redirection', 'redirection_group_edited', 'info', array( 'group_id' => (int) $m[1], 'prev_group_name' => isset( $p['name'] ) ? (string) $p['name'] : '', 'new_group_name' => isset( $p['name'] ) ? (string) $p['name'] : '' ) );
		} elseif ( preg_match( '#^/redirection/v1/setting/?$#', $route ) ) {
			self::log( 'Plugin_Redirection', 'redirection_options_saved', 'info', array( 'settings_changed' => implode( ', ', array_keys( (array) $p ) ) ) );
		} elseif ( preg_match( '#^/redirection/v1/plugin/delete/?$#', $route ) ) {
			self::log( 'Plugin_Redirection', 'redirection_options_removed_all', 'info', array() );
		}
		return $response;
	}

	/* ------------------------------------------------------------------ User Switching (as Simple History) */

	public static function us_to( $user_id, $old_user_id = 0 ) {
		$to   = get_userdata( (int) $user_id );
		$from = get_userdata( (int) $old_user_id );
		if ( $to && $from ) {
			self::log( 'PluginUserSwitchingLogger', 'switched_to_user', 'info', array( 'user_id' => (int) $user_id, 'old_user_id' => (int) $old_user_id, 'user_login_to' => $to->user_login, 'user_login_from' => $from->user_login, '_initiator' => 'wp_user', '_user_id' => (int) $from->ID, '_user_login' => $from->user_login, '_user_email' => $from->user_email ) );
		}
	}

	public static function us_back( $user_id, $old_user_id = false ) {
		$to = get_userdata( (int) $user_id );
		if ( ! $to ) {
			return;
		}
		if ( $old_user_id ) {
			$from = get_userdata( (int) $old_user_id );
			self::log( 'PluginUserSwitchingLogger', 'switched_back_user', 'info', array( 'user_id' => (int) $user_id, 'old_user_id' => (int) $old_user_id, 'user_login_to' => $to->user_login, 'user_login_from' => $from ? $from->user_login : '' ) );
		} else {
			self::log( 'PluginUserSwitchingLogger', 'switched_back_themself', 'info', array( 'user_id' => (int) $user_id, 'user_login_to' => $to->user_login ) );
		}
	}

	public static function us_off( $old_user_id ) {
		$u = get_userdata( (int) $old_user_id );
		if ( $u ) {
			self::log( 'PluginUserSwitchingLogger', 'switched_off_user', 'info', array( 'user_id' => (int) $old_user_id, 'user_login' => $u->user_login, '_initiator' => 'wp_user', '_user_id' => (int) $u->ID, '_user_login' => $u->user_login, '_user_email' => $u->user_email ) );
		}
	}

	/* ------------------------------------------------------------------ WP Crontrol (as Simple History) */

	/**
	 * @param string $action The crontrol/ action, without its prefix.
	 * @param array  $args   Its arguments: an event object (hook, schedule, args) or a hook / schedule name.
	 */
	public static function crontrol( $action, array $args ) {
		$key = array( 'added_new_php_event' => 'added_new_event', 'edited_php_event' => 'edited_event' );
		$key = isset( $key[ $action ] ) ? $key[ $action ] : $action;
		$ctx = array();
		$a   = isset( $args[0] ) ? $args[0] : null;
		if ( is_object( $a ) ) {
			$ctx['event_hook']          = isset( $a->hook ) ? (string) $a->hook : '';
			$ctx['event_schedule_name'] = isset( $a->schedule ) && $a->schedule ? (string) $a->schedule : 'None';
			$ctx['event_timestamp']     = isset( $a->timestamp ) ? (int) $a->timestamp : 0;
			$ctx['event_args']          = isset( $a->args ) ? (string) wp_json_encode( $a->args ) : '';
		} elseif ( in_array( $key, array( 'added_new_schedule', 'deleted_schedule' ), true ) ) {
			$ctx['schedule_name']     = is_string( $a ) ? $a : '';
			$ctx['schedule_interval'] = isset( $args[1] ) ? (int) $args[1] : 0;
			$ctx['schedule_display']  = isset( $args[2] ) ? (string) $args[2] : '';
		} else {
			$ctx['event_hook'] = is_string( $a ) ? $a : '';
		}
		self::log( 'PluginWPCrontrolLogger', $key, 'deleted_event' === $key || 'deleted_all_with_hook' === $key ? 'notice' : 'info', $ctx );
	}

	/* ------------------------------------------------------------------ WordPress AI plugin and Connectors (option changes, as Simple History) */

	/** @var array Connector API-key settings: option name => [ id, name ], found once. */
	private static $connectors = null;

	private static function connectors() {
		if ( null === self::$connectors ) {
			self::$connectors = array();
			if ( function_exists( 'wp_get_connectors' ) ) {
				foreach ( (array) wp_get_connectors() as $id => $c ) {
					$auth = isset( $c['authentication'] ) ? (array) $c['authentication'] : array();
					if ( isset( $auth['method'], $auth['setting_name'] ) && 'api_key' === $auth['method'] && ! isset( self::$connectors[ $auth['setting_name'] ] ) ) {
						self::$connectors[ (string) $auth['setting_name'] ] = array( (string) $id, isset( $c['name'] ) ? (string) $c['name'] : (string) $id );
					}
				}
			}
		}
		return self::$connectors;
	}

	public static function option_added( $option, $value ) {
		self::option_changed( $option, null, $value, true );
	}

	public static function option_changed( $option, $old, $new, $added = false ) {
		$option = (string) $option;
		$conn   = self::connectors();
		if ( isset( $conn[ $option ] ) ) {
			// Never the key itself: only that one was added, changed or removed.
			if ( $added || ( '' === (string) ( is_scalar( $old ) ? $old : '' ) && '' !== (string) ( is_scalar( $new ) ? $new : '' ) ) ) {
				$key = 'connector_api_key_added';
			} elseif ( '' === (string) ( is_scalar( $new ) ? $new : '' ) ) {
				$key = 'connector_api_key_removed';
			} else {
				$key = 'connector_api_key_updated';
			}
			if ( ! $added || '' !== (string) ( is_scalar( $new ) ? $new : '' ) ) {
				self::log( 'ConnectorsLogger', $key, 'notice', array( 'connector_id' => $conn[ $option ][0], 'connector_name' => $conn[ $option ][1] ) );
			}
			return;
		}
		if ( 0 !== strpos( $option, 'wpai_' ) ) {
			return;
		}
		if ( 'wpai_features_enabled' === $option ) {
			self::log( 'PluginWPAILogger', $new ? 'ai_features_global_enabled' : 'ai_features_global_disabled', 'info', array() );
		} elseif ( 'wpai_connector_approvals' === $option || 'wpai_connector_approval_pending' === $option ) {
			$flat = static function ( $v ) {
				$out = array();
				foreach ( (array) $v as $conn_id => $callers ) {
					foreach ( (array) $callers as $k => $c ) {
						$caller           = is_string( $k ) ? $k : ( is_scalar( $c ) ? (string) $c : '' );
						$out[ $conn_id . '|' . $caller ] = array( (string) $conn_id, $caller );
					}
				}
				return $out;
			};
			$o = $flat( $old );
			$n = $flat( $new );
			$pending = 'wpai_connector_approval_pending' === $option;
			foreach ( array_diff_key( $n, $o ) as $pair ) {
				self::log( 'PluginWPAILogger', $pending ? 'ai_connector_access_requested' : 'ai_connector_access_approved', 'info', array( 'connector_name' => $pair[0], 'caller_name' => $pair[1] ) );
			}
			foreach ( array_diff_key( $o, $n ) as $pair ) {
				if ( ! $pending ) {
					self::log( 'PluginWPAILogger', 'ai_connector_access_revoked', 'info', array( 'connector_name' => $pair[0], 'caller_name' => $pair[1] ) );
				}
			}
		} elseif ( preg_match( '/^wpai_feature_(.+)_field_developer$/', $option, $m ) ) {
			self::log( 'PluginWPAILogger', 'ai_feature_model_changed', 'info', array( 'feature_name' => $m[1], 'prev_model' => is_scalar( $old ) ? (string) $old : '', 'new_model' => is_scalar( $new ) ? (string) $new : '' ) );
		} elseif ( preg_match( '/^wpai_feature_(.+)_field_(.+)$/', $option, $m ) ) {
			self::log( 'PluginWPAILogger', 'ai_feature_setting_changed', 'info', array( 'feature_name' => $m[1], 'setting_label' => $m[2] ) );
		} elseif ( preg_match( '/^wpai_feature_(.+)_enabled$/', $option, $m ) ) {
			self::log( 'PluginWPAILogger', $new ? 'ai_feature_enabled' : 'ai_feature_disabled', 'info', array( 'feature_name' => $m[1] ) );
		}
	}

	public static function option_before_delete( $option ) {
		$conn = self::connectors();
		if ( isset( $conn[ (string) $option ] ) ) {
			self::$before[ 'opt' . $option ] = '' !== (string) get_option( $option, '' );
		}
	}

	public static function option_deleted( $option ) {
		$conn = self::connectors();
		if ( isset( $conn[ (string) $option ] ) && ! empty( self::$before[ 'opt' . $option ] ) ) {
			self::log( 'ConnectorsLogger', 'connector_api_key_removed', 'notice', array( 'connector_id' => $conn[ $option ][0], 'connector_name' => $conn[ $option ][1] ) );
		}
	}

	/* ------------------------------------------------------------------ WooCommerce (the WooCommerce Logger add-on's events) */

	public static function wc_order_edited( $order_id ) {
		if ( is_admin() ) {
			self::log( 'WooCommerceLogger', 'order_edited', 'info', array( 'order_id' => (int) $order_id, '_object_type' => 'shop_order', '_object_id' => (int) $order_id, '_object_name' => '#' . (int) $order_id ) );
		}
	}

	public static function wc_order_status( $order_id, $old, $new ) {
		self::log( 'WooCommerceLogger', 'order_status_changed', 'info', array( 'order_id' => (int) $order_id, 'old_status' => (string) $old, 'new_status' => (string) $new, '_object_type' => 'shop_order', '_object_id' => (int) $order_id, '_object_name' => '#' . (int) $order_id ) );
	}

	private static function wc_product( $id, $key ) {
		$p = function_exists( 'wc_get_product' ) ? wc_get_product( $id ) : null;
		if ( ! $p || ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) ) {
			return;
		}
		static $seen = array();
		if ( isset( $seen[ $id . $key ] ) ) {
			return; // WooCommerce may save a product more than once in a request.
		}
		$seen[ $id . $key ] = 1;
		self::log( 'WooCommerceLogger', $key, 'info', array( 'product_id' => (int) $id, 'product_name' => $p->get_name(), 'product_sku' => $p->get_sku(), 'product_price' => $p->get_price(), 'product_status' => $p->get_status(), '_object_type' => 'product', '_object_id' => (int) $id, '_object_name' => $p->get_name() ) );
	}

	public static function wc_product_new( $id ) {
		self::wc_product( $id, 'product_created' );
	}

	public static function wc_product_updated( $id ) {
		self::wc_product( $id, 'product_updated' );
	}

	private static function wc_coupon( $id, $key ) {
		$code = get_the_title( (int) $id );
		self::log( 'WooCommerceLogger', $key, 'info', array( 'coupon_id' => (int) $id, 'coupon_code' => (string) $code, '_object_type' => 'shop_coupon', '_object_id' => (int) $id, '_object_name' => (string) $code ) );
	}

	public static function wc_coupon_new( $id ) {
		self::wc_coupon( $id, 'coupon_created' );
	}

	public static function wc_coupon_updated( $id ) {
		self::wc_coupon( $id, 'coupon_updated' );
	}

	public static function wc_coupon_deleted( $id ) {
		self::wc_coupon( $id, 'coupon_deleted' );
	}

	/** WooCommerce saved a settings tab. Its tab and section are read only with the save's own nonce, which WooCommerce checked just before. */
	public static function wc_settings() {
		if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'woocommerce-settings' ) || ! current_user_can( 'manage_woocommerce' ) ) {
			return;
		}
		$tab     = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'general';
		$section = isset( $_GET['section'] ) ? sanitize_key( wp_unslash( $_GET['section'] ) ) : '';
		self::log( 'WooCommerceLogger', 'settings_updated', 'info', array( 'settings_tab' => $tab, 'settings_section' => $section ) );
	}

	public static function wc_account( $user_id ) {
		$u = get_userdata( (int) $user_id );
		if ( $u ) {
			self::log( 'WooCommerceLogger', 'account_details_updated', 'info', array( 'customer_id' => (int) $user_id, 'customer_login' => $u->user_login, '_object_type' => 'user', '_object_id' => (int) $user_id, '_object_name' => $u->user_login ) );
		}
	}

	/* ------------------------------------------------------------------ Gravity Forms */

	private static function gf_title( $form_id ) {
		if ( class_exists( 'GFAPI', false ) ) {
			$f = GFAPI::get_form( (int) $form_id );
			if ( is_array( $f ) && isset( $f['title'] ) ) {
				return (string) $f['title'];
			}
		}
		return '#' . (int) $form_id;
	}

	private static function gf( $key, $form_id, array $more = array() ) {
		$title = self::gf_title( $form_id );
		self::log( 'GravityFormsLogger', $key, 'info', $more + array( 'form_id' => (int) $form_id, 'form_title' => $title, '_object_type' => 'gf_form', '_object_id' => (int) $form_id, '_object_name' => $title ) );
	}

	public static function gf_saved( $form, $is_new = false ) {
		if ( is_array( $form ) && isset( $form['id'] ) ) {
			self::gf( $is_new ? 'form_created' : 'form_updated', (int) $form['id'] );
		}
	}

	public static function gf_trashed( $id ) {
		self::gf( 'form_trashed', $id );
	}

	public static function gf_restored( $id ) {
		self::gf( 'form_restored', $id );
	}

	public static function gf_deleted( $id ) {
		self::gf( 'form_deleted', $id );
	}

	public static function gf_activated( $id ) {
		self::gf( 'form_activated', $id );
	}

	public static function gf_deactivated( $id ) {
		self::gf( 'form_deactivated', $id );
	}

	public static function gf_entry_updated( $form, $entry_id ) {
		if ( is_array( $form ) && isset( $form['id'] ) ) {
			self::gf( 'entry_updated', (int) $form['id'], array( 'entry_id' => (int) $entry_id ) );
		}
	}

	public static function gf_entry_deleted( $entry_id ) {
		$form_id = 0;
		if ( class_exists( 'GFAPI', false ) ) {
			$e = GFAPI::get_entry( (int) $entry_id );
			if ( is_array( $e ) && isset( $e['form_id'] ) ) {
				$form_id = (int) $e['form_id'];
			}
		}
		self::gf( 'entry_deleted', $form_id, array( 'entry_id' => (int) $entry_id ) );
	}

	/* ------------------------------------------------------------------ WPForms (also DoctorX Forms' imports look alike) */

	public static function wpf_saved( $form_id, $data = array() ) {
		$title = isset( $data['settings']['form_title'] ) ? (string) $data['settings']['form_title'] : get_the_title( (int) $form_id );
		self::log( 'WPFormsLogger', 'form_saved', 'info', array( 'form_id' => (int) $form_id, 'form_title' => $title, '_object_type' => 'wpforms', '_object_id' => (int) $form_id, '_object_name' => $title ) );
	}

	public static function wpf_deleted( $post_id ) {
		$p = get_post( (int) $post_id );
		if ( $p && 'wpforms' === $p->post_type ) {
			self::log( 'WPFormsLogger', 'form_deleted', 'notice', array( 'form_id' => (int) $post_id, 'form_title' => $p->post_title, '_object_type' => 'wpforms', '_object_id' => (int) $post_id, '_object_name' => $p->post_title ) );
		}
	}

	public static function wpf_entry_edited( $form_data, $response = array(), $updated_fields = array(), $entry = null ) {
		$id    = is_object( $entry ) && isset( $entry->entry_id ) ? (int) $entry->entry_id : 0;
		$title = isset( $form_data['settings']['form_title'] ) ? (string) $form_data['settings']['form_title'] : '';
		self::log( 'WPFormsLogger', 'entry_edited', 'info', array( 'entry_id' => $id, 'form_title' => $title, 'fields_changed' => count( (array) $updated_fields ) ) );
	}

	public static function wpf_entry_deleted( $ids ) {
		foreach ( array_slice( (array) $ids, 0, 100 ) as $id ) {
			self::log( 'WPFormsLogger', 'entry_deleted', 'notice', array( 'entry_id' => (int) $id ) );
		}
	}

	/* ------------------------------------------------------------------ Elementor */

	public static function el_saved( $document, $data = array() ) {
		if ( ! is_object( $document ) || ! method_exists( $document, 'get_main_id' ) ) {
			return;
		}
		$id   = (int) $document->get_main_id();
		$post = get_post( $id );
		if ( ! $post ) {
			return;
		}
		$key = 'elementor_library' === $post->post_type ? 'template_saved' : 'document_saved';
		self::log( 'ElementorLogger', $key, 'info', array( 'post_id' => $id, 'post_type' => $post->post_type, 'post_title' => $post->post_title, 'post_status' => isset( $data['settings']['post_status'] ) ? (string) $data['settings']['post_status'] : $post->post_status, '_object_type' => $post->post_type, '_object_id' => $id, '_object_name' => $post->post_title ) );
	}

	/** Elementor's settings screen saved a setting (through options.php, with the nonce WordPress made for that screen). */
	public static function el_option( $option, $old = null, $new = null ) {
		if ( ! is_admin() || 0 !== strpos( (string) $option, 'elementor_' ) || preg_match( '/(_version|_log|_cache|_transient|_remote_info|_connect_|_tracker|_notice|_active_kit|_onboarded|_scheme_)/', (string) $option ) ) {
			return;
		}
		if ( isset( $_POST['option_page'], $_POST['_wpnonce'] ) && 'elementor' === sanitize_key( wp_unslash( $_POST['option_page'] ) ) && current_user_can( 'manage_options' ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'elementor-options' ) ) {
			self::log( 'ElementorLogger', 'settings_updated', 'info', array( 'option_name' => (string) $option ) );
		}
	}

	/* ------------------------------------------------------------------ Debug and Monitor */

	public static function mail_sent( $data ) {
		$to = isset( $data['to'] ) ? (array) $data['to'] : array();
		self::log( 'DebugMonitorLogger', 'email_sent', 'debug', array( 'to' => implode( ', ', array_map( array( 'DoctorX_Hardening_Activity_Loggers', 'mask_email' ), array_slice( $to, 0, 10 ) ) ), 'subject' => isset( $data['subject'] ) ? mb_substr( (string) $data['subject'], 0, 200 ) : '' ) );
	}

	public static function http_done( $response, $context = '', $class = '', $args = array(), $url = '' ) {
		if ( 'response' !== $context || ! empty( $args['headers']['X-DRX-Activity'] ) ) {
			return; // Our own alerts and forwarding are left out (they would record themselves without end).
		}
		$u      = wp_parse_url( (string) $url );
		$status = is_wp_error( $response ) ? $response->get_error_code() : (string) wp_remote_retrieve_response_code( $response );
		self::log( 'DebugMonitorLogger', 'http_request', is_wp_error( $response ) ? 'warning' : 'debug', array( 'method' => isset( $args['method'] ) ? (string) $args['method'] : 'GET', 'host' => isset( $u['host'] ) ? (string) $u['host'] : '', 'path' => self::safe_path( isset( $u['path'] ) ? (string) $u['path'] : '/' ), 'status' => $status, 'query_keys' => isset( $u['query'] ) ? implode( ',', array_keys( wp_parse_args( $u['query'] ) ) ) : '' ) );
	}

	/**
	 * A request's path without the secrets some services keep in it (review 1): Slack, Discord and Teams webhook
	 * addresses, Telegram's bot token (/bot123:ABC.../), keys in a path. A part that looks like a key (16 or more
	 * letters and digits with both in it, or anything with a colon) is shown as ***.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	public static function safe_path( $path ) {
		$parts = explode( '/', mb_substr( (string) $path, 0, 300 ) );
		foreach ( $parts as $i => $p ) {
			$d = rawurldecode( $p );
			if ( false !== strpos( $d, ':' ) || ( strlen( $d ) >= 16 && preg_match( '/\d/', $d ) && preg_match( '/[A-Za-z]/', $d ) ) || ( strlen( $d ) >= 24 && preg_match( '/^[A-Za-z0-9_\-]+$/', $d ) ) ) {
				$parts[ $i ] = '***';
			}
		}
		return implode( '/', $parts );
	}

	public static function cron_ran( $pre, $timestamp = 0, $hook = '' ) {
		if ( wp_doing_cron() && is_string( $hook ) && '' !== $hook ) {
			self::log( 'DebugMonitorLogger', 'cron_ran', 'debug', array( 'hook' => $hook, 'scheduled_for' => gmdate( 'Y-m-d H:i:s', (int) $timestamp ) ) );
		}
		return $pre;
	}

	public static function rest_done( $response, $server = null, $request = null ) {
		if ( $request instanceof WP_REST_Request && 0 !== stripos( (string) $request->get_route(), '/doctorx-hardening/v1/activity' ) ) {
			$status = $response instanceof WP_HTTP_Response ? (string) $response->get_status() : '';
			self::log( 'DebugMonitorLogger', 'rest_request', 'debug', array( 'method' => $request->get_method(), 'route' => mb_substr( (string) $request->get_route(), 0, 200 ), 'status' => $status ) );
		}
		return $response;
	}
}
