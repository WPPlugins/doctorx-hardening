<?php
/**
 * The activity record: who did what on the site, and when. It records what Simple History records (sign-ins and
 * failed sign-ins, content, media, plugins, themes, updates, settings, users, comments, menus, widgets, Site Health
 * and more), with the same detail (the address a request came from, the X-Forwarded-For addresses, the browser,
 * the name somebody tried, whether it came through XML-RPC) and the same wording, so events imported from Simple
 * History read as they did there.
 *
 * OFF until it is switched on under Settings → Hardening. While it is off this class adds no hook, makes no table
 * and writes nothing; the settings screen shows the switch only.
 *
 * Kept in one table, {prefix}drxh_activity. Times are stored in UTC (as WordPress stores post dates in *_gmt) and
 * shown in the website's own time zone. Repeated failed sign-ins from one address within an hour are kept as one
 * event with a count (Simple History's "occasions"), so a password-guessing run costs one UPDATE per attempt.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity {

	const OPTION     = 'doctorx_hardening_activity';
	const DB_OPTION  = 'doctorx_hardening_activity_db';
	const DB_VERSION = 2; // 2: the "sticky" column (events pinned to the top).
	const TABLE      = 'drxh_activity';
	const PURGE_HOOK = 'doctorx_hardening_activity_daily';
	const OWN        = 'DoctorXActivity';
	const MORE_HOOK  = 'doctorx_hardening_activity_purge_more';

	/** How long repeated failed sign-ins from one address are counted on one event. */
	const GROUP_WINDOW = HOUR_IN_SECONDS;

	/** @var array|null The message catalogue, loaded on first use. */
	private static $catalogue = null;

	/** @var bool Set while the record writes, so its own option writes are not recorded as changes. */
	private static $writing = false;

	/**
	 * The settings. All of it is off until "on" is ticked.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'on'           => 0,
			'keep_days'    => 60,
			'ip'           => 'masked', // 'masked' keeps the address without its last part (as Simple History does by default); 'full' keeps it whole.
			'dashboard'    => 1,
			'admin_bar'    => 1,
			'per_page'     => 20,
			'per_widget'   => 5,
			'viewers'      => 'by_kind', // 'by_kind': as Simple History, each person sees the kinds of events their role may manage; 'admins': administrators only.
			'rss'          => 0,
			'rss_secret'   => '',
			'report'       => 0,
			'report_to'    => '',
			'menu'         => 'tools', // 'tools': under Tools; 'dashboard': under Dashboard; 'bottom': its own menu near the bottom; 'none'. (0.6.7: no menu near the top.)
			'reactions'    => 1, // People who may read an event can react to it (Simple History: on by default).
			'core_files'   => 0, // Check WordPress's own files against WordPress.org's checksums once a day.
			'file'         => 0, // Also write each event to a daily log file (Simple History's free "file channel").
			// 0.5.0: everything below is OFF (or empty) until it is switched on, on the record's "More settings" screen.
			'file_format'    => 'text', // text (as before), jsonl, logfmt, rfc5424.
			'richer'         => 0, // Relative times, a table of what changed, image previews, people cards, date presets, exclusions, subnets, failed emails box.
			'since_visit'    => 0, // Mark what is new since the person's last look, and say when new events arrive.
			'notes'          => 0, // Notes on events.
			'entries'        => 0, // A form to add an event by hand (with a date in the past if needed).
			'plugin_loggers' => 0, // Record what other plugins do (ACF, Redirection, WooCommerce, ...), each only when it is there.
			'monitor'        => array(), // Debug and monitor: any of mail, http, cron, rest.
			'detective'      => 0, // Detective mode: the request's details on every event (secrets masked).
			'failed_max'     => 0, // At most this many failed sign-ins recorded in 24 hours (0 = no limit).
			'muted'          => array(), // Kinds ("Logger") or single events ("Logger:key") not recorded.
			'stealth'        => '', // Only these people may see the record: emails and *@domain, comma separated ('' = off).
			'viewer_roles'   => array(), // Roles that may open the record besides administrators (each reads the kinds it may manage).
			'geo'            => '', // Where an address is looked up: '' (nowhere), 'mmdb' (a file on this server), 'ipinfo' (ipinfo.io with the owner's token).
			'geo_mmdb'       => '', // Path of the .mmdb file.
			'geo_dns'        => 0, // Also ask the address's host name (reverse DNS), when somebody opens it.
			'geo_map'        => 0, // A map of where sign-ins came from on History insights.
			'palette'        => 0, // Commands in WordPress's command palette.
			'post_panel'     => array(), // Post types whose editor shows an "Activity" panel.
			'post_column'    => 0, // A "History" column in the posts and pages lists.
			'abilities'      => 0, // Offer the record to AI agents through WordPress's Abilities API.
			'network_bar'    => 0, // Multisite: each site's record in the admin bar's My Sites.
			'this_page'      => 0, // Admin bar: "Events for this page".
			'json_feed'      => 0, // The feed also as a JSON Feed.
			'rest_more'      => 0, // More REST API routes: one event, new since, stats, user card, search options, alerts and forwarding.
			'report_rich'    => 0, // The weekly email names who signed in, what was edited, plugin versions, uploads, comments, themes.
			'purge_notice'   => 0, // Say on the record's screen when its oldest events are about to be removed.
			'alerts'         => 0, // Send alerts.
			'alert_dest'     => array(), // Alert destinations: id => settings (their secrets are sealed in the vault).
			'alert_rules'    => array(), // Alert rules: id => settings.
			'forward'        => 0, // Forward every event.
			'forward_dest'   => array(), // Forwarding destinations: id => settings (their secrets are sealed in the vault).
		);
	}

	/** The capability the record asks for when roles or stealth mode decide who may open it (granted in grant_view()). */
	const VIEW_CAP = 'drxh_view_activity';

	/** @var string|null A date (UTC) for the next event: manual entries with a date in the past, and backfill. */
	private static $at = null;

	/** @var int[] Failed sign-ins counted in this request (the limit is asked once). */
	private static $failed_seen = null;

	/** @return array The saved settings, filled in from the defaults. */
	public static function settings() {
		$saved = get_option( self::OPTION, array() );
		$saved = is_array( $saved ) ? array_intersect_key( $saved, self::defaults() ) : array();
		return array_merge( self::defaults(), $saved );
	}

	/** @return bool Is the record switched on? (One autoloaded option: no query.) */
	public static function is_on() {
		$s = get_option( self::OPTION, array() );
		return is_array( $s ) && ! empty( $s['on'] );
	}

	/** @return string The table's name. */
	public static function table() {
		global $wpdb;
		// Where the database refused to rename the table of earlier versions, the record keeps using it (see
		// DoctorX_Hardening::rename_once()): one autoloaded option, no query.
		return $wpdb->prefix . ( 'kept-table' === get_option( DoctorX_Hardening::NAMES ) ? DoctorX_Hardening::OLD_TABLE : self::TABLE );
	}

	/**
	 * Wired from the plugin's main file. With the record off, nothing is hooked here at all (the settings screen
	 * still shows the switch: see DoctorX_Hardening_Activity_Admin::settings_section()).
	 */
	public static function init() {
		if ( ! self::is_on() ) {
			return;
		}
		if ( (int) get_option( self::DB_OPTION, 0 ) < self::DB_VERSION ) {
			self::install();
		}
		DoctorX_Hardening_Activity_Loggers::init();
		DoctorX_Hardening_Activity_Extras::init();
		DoctorX_Hardening_Activity_Admin::init(); // Hooks only: the screens, the dashboard widget and the admin bar link cost nothing until shown.
		add_action( self::PURGE_HOOK, array( __CLASS__, 'daily' ) );
		add_action( self::MORE_HOOK, array( __CLASS__, 'purge' ) );
		// 0.5.0: each part hooks in only when its own setting is on (with every setting off, nothing below adds a hook).
		$s = self::settings();
		if ( ! empty( $s['viewer_roles'] ) || '' !== trim( (string) $s['stealth'] ) ) {
			add_filter( 'user_has_cap', array( __CLASS__, 'grant_view' ), 10, 4 );
		}
		DoctorX_Hardening_Activity_Plugins::init( $s );
		DoctorX_Hardening_Activity_Tools::init( $s );
		DoctorX_Hardening_Activity_Alerts::init( $s );
		DoctorX_Hardening_Activity_Forward::init( $s );
		if ( is_admin() ) {
			// On init, not while plugins load: looking at the schedule list makes other plugins name their schedules
			// (translated) before WordPress allows translations.
			add_action( 'init', array( __CLASS__, 'ensure_purge' ) );
		}
	}

	/** The daily clean-up of old records is scheduled (once). */
	public static function ensure_purge() {
		if ( ! wp_next_scheduled( self::PURGE_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::PURGE_HOOK );
		}
	}

	/** Make (or bring up to date) the table. dbDelta only adds; nothing is ever dropped here. */
	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table   = esc_sql( self::table() ); // This plugin's own table name (the site's prefix and a fixed name).
		$charset = $wpdb->get_charset_collate();
		dbDelta(
			"CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_at datetime NOT NULL,
			last_at datetime NOT NULL,
			logger varchar(40) NOT NULL DEFAULT '',
			level varchar(20) NOT NULL DEFAULT 'info',
			message_key varchar(80) NOT NULL DEFAULT '',
			message varchar(255) NOT NULL DEFAULT '',
			initiator varchar(16) NOT NULL DEFAULT 'other',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			user_login varchar(60) NOT NULL DEFAULT '',
			object_type varchar(40) NOT NULL DEFAULT '',
			object_id bigint(20) unsigned NOT NULL DEFAULT 0,
			object_name varchar(255) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			xff varchar(255) NOT NULL DEFAULT '',
			ua varchar(255) NOT NULL DEFAULT '',
			via varchar(10) NOT NULL DEFAULT 'web',
			occasions_id char(32) NOT NULL DEFAULT '',
			count int(10) unsigned NOT NULL DEFAULT 1,
			names varchar(1000) NOT NULL DEFAULT '',
			context longtext NULL,
			sh_id bigint(20) unsigned NULL DEFAULT NULL,
			sticky tinyint(1) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			KEY last_at (last_at),
			KEY occasions (occasions_id,last_at),
			KEY logger_at (logger,last_at),
			KEY user_at (user_id,last_at),
			KEY ip (ip),
			UNIQUE KEY sh_id (sh_id),
			KEY sticky (sticky)
			) {$charset};"
		);
		update_option( self::DB_OPTION, self::DB_VERSION, true );
	}

	/** @return array The catalogue of loggers: name, capability and messages (see includes/activity-messages.php). */
	public static function catalogue() {
		if ( null === self::$catalogue ) {
			self::$catalogue = (array) include DOCTORX_HARDENING_DIR . 'includes/activity-messages.php';
		}
		return self::$catalogue;
	}

	/**
	 * The name people read for a logger ("kind").
	 *
	 * @param string $logger Logger slug.
	 * @return string
	 */
	public static function logger_name( $logger ) {
		$names = array(
			'SimpleUserLogger'             => __( 'Users and sign-ins', 'doctorx-hardening' ),
			'SimplePostLogger'             => __( 'Posts and pages', 'doctorx-hardening' ),
			'SimpleMediaLogger'            => __( 'Media', 'doctorx-hardening' ),
			'SimplePluginLogger'           => __( 'Plugins', 'doctorx-hardening' ),
			'SimpleThemeLogger'            => __( 'Themes and widgets', 'doctorx-hardening' ),
			'SimpleCoreUpdatesLogger'      => __( 'WordPress updates', 'doctorx-hardening' ),
			'AvailableUpdatesLogger'       => __( 'Updates available', 'doctorx-hardening' ),
			'SimpleCategoriesLogger'       => __( 'Categories and tags', 'doctorx-hardening' ),
			'SimpleMenuLogger'             => __( 'Menus', 'doctorx-hardening' ),
			'SimpleOptionsLogger'          => __( 'Settings', 'doctorx-hardening' ),
			'SimpleCommentsLogger'         => __( 'Comments', 'doctorx-hardening' ),
			'SiteHealthLogger'             => __( 'Site Health', 'doctorx-hardening' ),
			'SimpleExportLogger'           => __( 'Export', 'doctorx-hardening' ),
			'SH_Privacy_Logger'            => __( 'Privacy', 'doctorx-hardening' ),
			'SH_Translations_Logger'       => __( 'Translations', 'doctorx-hardening' ),
			'FileEditsLogger'              => __( 'File edits', 'doctorx-hardening' ),
			'SiteEditorLogger'             => __( 'Site editor', 'doctorx-hardening' ),
			'SimpleRoleCapabilityLogger'   => __( 'Roles', 'doctorx-hardening' ),
			'MailFailureLogger'            => __( 'Failed emails', 'doctorx-hardening' ),
			'SimpleHistoryLogger'          => __( 'Simple History (imported)', 'doctorx-hardening' ),
			'CoreFilesLogger'              => __( 'WordPress\'s own files', 'doctorx-hardening' ),
			'DoctorXHardening'             => __( 'Two-step sign-in', 'doctorx-hardening' ),
			'DoctorXSignInGuard'           => __( 'Sign-in guard', 'doctorx-hardening' ),
			self::OWN                      => __( 'Activity record', 'doctorx-hardening' ),
			'WooCommerceLogger'            => __( 'WooCommerce', 'doctorx-hardening' ),
			'GravityFormsLogger'           => __( 'Gravity Forms', 'doctorx-hardening' ),
			'WPFormsLogger'                => __( 'WPForms', 'doctorx-hardening' ),
			'ElementorLogger'              => __( 'Elementor', 'doctorx-hardening' ),
			'DebugMonitorLogger'           => __( 'Debug and monitor', 'doctorx-hardening' ),
			'Plugin_ACF'                   => __( 'Advanced Custom Fields', 'doctorx-hardening' ),
			'Plugin_BeaverBuilder'         => __( 'Beaver Builder', 'doctorx-hardening' ),
			'Plugin_DuplicatePost'         => __( 'Duplicate Post', 'doctorx-hardening' ),
			'Plugin_LimitLoginAttempts'    => __( 'Limit Login Attempts', 'doctorx-hardening' ),
			'Plugin_Redirection'           => __( 'Redirection', 'doctorx-hardening' ),
			'PluginEnableMediaReplaceLogger' => __( 'Enable Media Replace', 'doctorx-hardening' ),
			'PluginUserSwitchingLogger'    => __( 'User Switching', 'doctorx-hardening' ),
			'PluginWPCrontrolLogger'       => __( 'WP Crontrol', 'doctorx-hardening' ),
			'SH_Jetpack_Logger'            => __( 'Jetpack', 'doctorx-hardening' ),
			'PluginWPAILogger'             => __( 'WordPress AI', 'doctorx-hardening' ),
			'ConnectorsLogger'             => __( 'Connectors (API keys)', 'doctorx-hardening' ),
			'NotesLogger'                  => __( 'Notes', 'doctorx-hardening' ),
			'CustomEntryLogger'            => __( 'Entries added by hand', 'doctorx-hardening' ),
		);
		if ( isset( $names[ $logger ] ) ) {
			return $names[ $logger ];
		}
		$cat = self::catalogue();
		return isset( $cat[ $logger ]['name'] ) ? (string) $cat[ $logger ]['name'] : (string) $logger;
	}

	/**
	 * The capability that lets a person read a logger's events (Simple History's rule).
	 *
	 * @param string $logger Logger slug.
	 * @return string
	 */
	public static function logger_cap( $logger ) {
		$cat = self::catalogue();
		$cap = isset( $cat[ $logger ]['cap'] ) && '' !== $cat[ $logger ]['cap'] ? (string) $cat[ $logger ]['cap'] : 'manage_options';
		/**
		 * The capability needed to read one kind of event in the activity record.
		 *
		 * @param string $cap    Capability.
		 * @param string $logger Logger slug, such as SimpleUserLogger.
		 */
		return (string) apply_filters( 'doctorx_hardening_activity_logger_cap', $cap, $logger );
	}

	/**
	 * The message template for a logger's event key.
	 *
	 * @param string $logger Logger slug.
	 * @param string $key    Message key.
	 * @return string
	 */
	public static function template( $logger, $key ) {
		$cat = self::catalogue();
		return isset( $cat[ $logger ]['messages'][ $key ] ) ? (string) $cat[ $logger ]['messages'][ $key ] : (string) $key;
	}

	/** @return string The capability to open the record at all. */
	public static function view_cap() {
		$s   = self::settings();
		$cap = 'admins' === $s['viewers'] ? 'manage_options' : 'edit_pages';
		if ( ! empty( $s['viewer_roles'] ) || '' !== trim( (string) $s['stealth'] ) ) {
			$cap = self::VIEW_CAP; // Granted by grant_view(): the chosen roles and/or only the named people.
		}
		/**
		 * Who may open the activity record (each event is then shown only to those its kind allows).
		 *
		 * @param string $cap Capability.
		 */
		return (string) apply_filters( 'doctorx_hardening_activity_view_cap', $cap );
	}

	/**
	 * The loggers the current person may read.
	 *
	 * @param int $user_id User (0 = current).
	 * @return string[]|true True when every logger (administrators).
	 */
	public static function readable_loggers( $user_id = 0 ) {
		$user_id = $user_id ? (int) $user_id : get_current_user_id();
		if ( user_can( $user_id, 'manage_options' ) ) {
			return true;
		}
		$s = self::settings();
		if ( 'admins' === $s['viewers'] && ! array_intersect( (array) $s['viewer_roles'], self::roles_of( $user_id ) ) ) {
			return array();
		}
		$out = array();
		foreach ( array_keys( self::catalogue() ) as $logger ) {
			if ( user_can( $user_id, self::logger_cap( $logger ) ) ) {
				$out[] = $logger;
			}
		}
		return $out;
	}

	/**
	 * A person's roles.
	 *
	 * @param int $user_id User.
	 * @return string[]
	 */
	public static function roles_of( $user_id ) {
		$u = get_userdata( (int) $user_id );
		return $u ? array_values( (array) $u->roles ) : array();
	}

	/**
	 * Does an email address pass stealth mode's list ("a@b.ca, *@team.ca")? An empty list lets everybody through.
	 *
	 * @param string $email Address.
	 * @param string $list  The list.
	 * @return bool
	 */
	public static function stealth_allows( $email, $list ) {
		$list = trim( (string) $list );
		if ( '' === $list ) {
			return true;
		}
		$email = strtolower( trim( (string) $email ) );
		if ( '' === $email ) {
			return false;
		}
		foreach ( preg_split( '/[\s,;]+/', strtolower( $list ) ) as $one ) {
			if ( '' === $one ) {
				continue;
			}
			if ( 0 === strpos( $one, '*@' ) ? substr( $email, -strlen( substr( $one, 1 ) ) ) === substr( $one, 1 ) : $one === $email ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * user_has_cap: grant VIEW_CAP to administrators and to the chosen roles (or, with no roles chosen, to whoever
	 * has the capability the "Who may read it" setting names), and with stealth mode only to the people it names.
	 *
	 * @param array   $all  The person's capabilities.
	 * @param array   $caps Asked for.
	 * @param array   $args Arguments.
	 * @param WP_User $user The person.
	 * @return array
	 */
	public static function grant_view( $all, $caps, $args, $user ) {
		if ( ! in_array( self::VIEW_CAP, (array) $caps, true ) || ! $user instanceof WP_User ) {
			return $all;
		}
		$s    = self::settings();
		$base = 'admins' === $s['viewers'] ? 'manage_options' : 'edit_pages';
		$ok   = ! empty( $all['manage_options'] ) || ( empty( $s['viewer_roles'] ) ? ! empty( $all[ $base ] ) : (bool) array_intersect( (array) $s['viewer_roles'], (array) $user->roles ) );
		$all[ self::VIEW_CAP ] = $ok && self::stealth_allows( $user->user_email, $s['stealth'] );
		return $all;
	}

	/** @return bool May the current person see addresses (IPs)? */
	public static function can_see_ips() {
		/**
		 * Whether the current person may see the addresses events came from.
		 *
		 * @param bool $can Default: administrators.
		 */
		return (bool) apply_filters( 'doctorx_hardening_activity_can_see_ips', current_user_can( 'manage_options' ) );
	}

	/* ------------------------------------------------------------------ writing */

	/**
	 * Record one event.
	 *
	 * @param string $logger  Logger slug (Simple History's, such as SimpleUserLogger).
	 * @param string $key     Message key, such as user_login_failed.
	 * @param string $level   info, notice, warning, error, debug, critical, alert, emergency.
	 * @param array  $context What is known about it. Keys starting with "_" are Simple History's own:
	 *                        _initiator, _user_id, _user_login, _user_email, _occasionsID. Also understood:
	 *                        _object_type, _object_id, _object_name, _group (repeated events from one address
	 *                        within an hour count up on one event), _name (a tried username, kept on the event).
	 * @return int The event's id, 0 when nothing was written.
	 */
	public static function log( $logger, $key, $level = 'info', array $context = array() ) {
		global $wpdb;
		if ( ! self::is_on() || self::$writing || DoctorX_Hardening_Activity_Origin::paused() ) {
			return 0;
		}
		/**
		 * Whether to record this event at all (as Simple History's simple_history/log/do_log filters).
		 *
		 * @param bool   $do      Record it.
		 * @param string $logger  Logger slug.
		 * @param string $key     Message key.
		 * @param array  $context The event's details.
		 */
		if ( ! apply_filters( 'doctorx_hardening_activity_do_log', true, $logger, $key, $context ) ) {
			return 0;
		}
		$s = self::settings();
		// Message control: whole kinds, or single events, the owner chose not to record.
		if ( $s['muted'] && ( in_array( (string) $logger, (array) $s['muted'], true ) || in_array( $logger . ':' . $key, (array) $s['muted'], true ) ) ) {
			return 0;
		}
		// The failed sign-in limit: past it within 24 hours, a failed sign-in is only counted (as Simple History does).
		if ( (int) $s['failed_max'] > 0 && 'SimpleUserLogger' === $logger && in_array( $key, array( 'user_login_failed', 'user_unknown_login_failed' ), true ) && self::over_failed_limit( (int) $s['failed_max'] ) ) {
			return 0;
		}
		self::$writing = true;
		try {
			$now      = null !== self::$at ? self::$at : gmdate( 'Y-m-d H:i:s' );
			self::$at = null;
			if ( ! empty( $s['detective'] ) ) {
				$context += DoctorX_Hardening_Activity_Tools::detective();
			}

			// Who: as Simple History decides it.
			$initiator = isset( $context['_initiator'] ) ? (string) $context['_initiator'] : '';
			unset( $context['_initiator'] );
			if ( '' === $initiator ) {
				$initiator = 'other';
				if ( function_exists( 'wp_get_current_user' ) && get_current_user_id() ) {
					$initiator = 'wp_user';
				}
				if ( defined( 'WP_CLI' ) && WP_CLI ) {
					$initiator = 'wp_cli';
				} elseif ( wp_doing_cron() ) {
					$initiator = 'wp';
					$context['_wp_cron_running'] = true;
				} elseif ( did_action( 'action_scheduler_before_execute' ) > did_action( 'action_scheduler_after_execute' ) + did_action( 'action_scheduler_failed_execution' ) ) {
					$initiator = 'wp'; // A scheduled action of Action Scheduler is running (as Simple History counts it).
				}
			}
			if ( ! isset( $context['_user_id'] ) && ! in_array( $initiator, array( 'wp', 'web_user', 'other' ), true ) && function_exists( 'wp_get_current_user' ) ) {
				$me = wp_get_current_user();
				if ( $me && $me->ID ) {
					$context['_user_id']    = (int) $me->ID;
					$context['_user_login'] = $me->user_login;
					$context['_user_email'] = $me->user_email;
					$roles                  = (array) $me->roles;
					$context['_user_role']  = (string) reset( $roles );
				}
			}

			// How the request came: XML-RPC, the REST API, WP-CLI, a scheduled job, or a page.
			$via = 'web';
			if ( defined( 'WP_CLI' ) && WP_CLI ) {
				$via = 'cli';
			} elseif ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
				$via                        = 'xmlrpc';
				$context['_xmlrpc_request'] = true;
			} elseif ( self::is_rest() ) {
				$via                          = 'rest';
				$context['_rest_api_request'] = true;
			} elseif ( wp_doing_cron() ) {
				$via = 'cron';
			} elseif ( wp_doing_ajax() ) {
				$via = 'ajax';
			}

			// Where from: the address, the X-Forwarded-For chain (and the other headers proxies use), the browser.
			$ip  = isset( $context['_server_remote_addr'] ) ? (string) $context['_server_remote_addr'] : self::ip( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REMOTE_ADDR'] ) ) : '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- validated as an address in ip().
			$xff = array();
			if ( ! isset( $context['_server_remote_addr'] ) ) {
				$context['_server_remote_addr'] = $ip;
				if ( DoctorX_Hardening_Guard::on( 'real_ip' ) ) {
					// 0.13.0: behind the proxies the owner named, the visitor's own address (the one the sign-in guard and
					// the limits use) is the event's address. The proxy's address stays with the event's details.
					$own = self::ip( DoctorX_Hardening_Guard::ip() );
					if ( '' !== $own && $own !== $ip ) {
						$context['_server_proxy_addr']  = $ip;
						$context['_server_remote_addr'] = $own;
						$ip                             = $own;
					}
				}
				foreach ( self::forward_headers() as $header ) {
					if ( empty( $_SERVER[ $header ] ) || ! is_string( $_SERVER[ $header ] ) ) {
						continue;
					}
					$n    = 0;
					$seen = array();
					foreach ( explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) ) as $one ) {
						if ( count( $seen ) >= 5 ) {
							break;
						}
						$one = self::ip( trim( $one ), true );
						if ( '' !== $one && ! in_array( $one, $seen, true ) ) {
							$context[ '_server_' . strtolower( $header ) . '_' . $n ] = $one;
							$seen[] = $one;
							if ( 'HTTP_X_FORWARDED_FOR' === $header ) {
								$xff[] = $one;
							}
						}
						++$n;
					}
				}
			} else {
				foreach ( $context as $k => $v ) {
					if ( 0 === strpos( (string) $k, '_server_http_x_forwarded_for_' ) ) {
						$xff[] = (string) $v;
					}
				}
			}
			$ua = '';
			if ( isset( $context['server_http_user_agent'] ) ) {
				$ua = (string) $context['server_http_user_agent'];
			} elseif ( ! empty( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) && 'cli' !== $via ) {
				$ua                                = mb_substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 );
				$context['server_http_user_agent'] = $ua;
			}
			if ( ! isset( $context['_server_http_referer'] ) && ! empty( $_SERVER['HTTP_REFERER'] ) && is_string( $_SERVER['HTTP_REFERER'] ) ) {
				$context['_server_http_referer'] = mb_substr( self::mask_query( esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) ), 0, 1000 );
			}

			// Control characters (a name typed with ESC or 0x01 in it) are taken out of everything kept: they would break
			// the feed's XML and could send escape sequences to a terminal that shows the log file.
			$context = self::clean_deep( $context );
			$ua      = self::clean( $ua );

			$object = array(
				'type' => isset( $context['_object_type'] ) ? (string) $context['_object_type'] : '',
				'id'   => isset( $context['_object_id'] ) ? (int) $context['_object_id'] : 0,
				'name' => isset( $context['_object_name'] ) ? (string) $context['_object_name'] : '',
			);
			$group  = isset( $context['_group'] ) ? (string) $context['_group'] : '';
			$name   = isset( $context['_name'] ) ? str_replace( ',', ' ', self::clean( (string) $context['_name'] ) ) : '';
			unset( $context['_object_type'], $context['_object_id'], $context['_object_name'], $context['_group'], $context['_name'] );
			$context['_message_key'] = (string) $key;
			$context                 = $context + DoctorX_Hardening_Activity_Origin::context();

			$user_id    = isset( $context['_user_id'] ) ? (int) $context['_user_id'] : 0;
			$user_login = isset( $context['_user_login'] ) ? (string) $context['_user_login'] : '';
			$table      = esc_sql( self::table() ); // This plugin's own table name (the site's prefix and a fixed name).
			$json       = wp_json_encode( $context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR );

			if ( '' !== $group ) {
				// Repeated events (failed sign-ins) from one address, by one route, within the hour: count them on
				// the newest such event. One UPDATE; an INSERT only when there is no such event yet.
				// Behind a proxy (Cloudflare, a load balancer) every visitor arrives from the proxy's address: the first public
				// X-Forwarded-For address, the visitor's own, is part of the key, so attackers behind one proxy keep their own rows.
				$client = $xff ? (string) $xff[0] : '';
				$occ     = md5( $logger . '|' . $key . '|' . $group . '|' . $ip . '|' . $client . '|' . $via );
				$changed = self::bump( $occ, $now, $ua, $json, $xff, $name );
				if ( ! $changed && '' !== $client ) {
					// X-Forwarded-For is whatever the sender writes: one machine that changes it on every attempt must not
					// get a row per attempt. Past a few rows from one address within the hour, its attempts count on one
					// row again (the address alone, as without a proxy).
					$cap  = max( 1, (int) apply_filters( 'doctorx_hardening_activity_group_clients', 20 ) );
					$have = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
						$wpdb->prepare(
							"SELECT COUNT(*) FROM ( SELECT 1 FROM %i WHERE ip = %s AND logger = %s AND message_key = %s AND via = %s AND last_at >= %s LIMIT %d ) x",
							self::table(),
							mb_substr( $ip, 0, 45 ),
							mb_substr( (string) $logger, 0, 40 ),
							mb_substr( (string) $key, 0, 80 ),
							$via,
							gmdate( 'Y-m-d H:i:s', time() - self::GROUP_WINDOW ),
							$cap
						)
					);
					if ( $have >= $cap ) {
						$occ     = md5( $logger . '|' . $key . '|' . $group . '|' . $ip . '||' . $via );
						$changed = self::bump( $occ, $now, $ua, $json, $xff, $name );
					}
				}
				if ( $changed ) {
					self::to_file( $logger, $key, $level, $initiator, $user_id, $user_login, $ip, $xff, $via, $context, $now );
					if ( ! empty( $s['alerts'] ) || ! empty( $s['forward'] ) ) {
						self::dispatch( (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE occasions_id = %s ORDER BY last_at DESC, id DESC LIMIT 1', self::table(), $occ ) ), $s ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
					}
					return -1; // Counted on an event already there.
				}
			} else {
				$occ_ctx = $context;
				unset( $occ_ctx['_server_http_referer'] );
				$occ = md5( (string) wp_json_encode( array( $logger, $level, $key, $occ_ctx ) ) );
			}

			$insert = static function () use ( $wpdb, $table, $now, $logger, $level, $key, $initiator, $user_id, $user_login, $object, $ip, $xff, $ua, $via, $occ, $name, $json ) {
				return $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
					$table,
					array(
						'created_at'   => $now,
						'last_at'      => $now,
						'logger'       => mb_substr( (string) $logger, 0, 40 ),
						'level'        => mb_substr( (string) $level, 0, 20 ),
						'message_key'  => mb_substr( (string) $key, 0, 80 ),
						'message'      => mb_substr( self::template( $logger, $key ), 0, 255 ),
						'initiator'    => mb_substr( $initiator, 0, 16 ),
						'user_id'      => $user_id,
						'user_login'   => mb_substr( $user_login, 0, 60 ),
						'object_type'  => mb_substr( $object['type'], 0, 40 ),
						'object_id'    => max( 0, $object['id'] ),
						'object_name'  => mb_substr( $object['name'], 0, 255 ),
						'ip'           => mb_substr( $ip, 0, 45 ),
						'xff'          => mb_substr( implode( ', ', $xff ), 0, 255 ),
						'ua'           => mb_substr( $ua, 0, 255 ),
						'via'          => $via,
						'occasions_id' => $occ,
						'count'        => 1,
						'names'        => mb_substr( $name, 0, 1000 ),
						'context'      => $json,
					),
					array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s' )
				);
			};
			$ok     = $insert();
			if ( ! $ok && '' !== (string) $wpdb->last_error && false !== stripos( (string) $wpdb->last_error, "doesn't exist" ) ) {
				// The table went missing (a restore, a hand-made copy): make it again and write the event once more.
				delete_option( self::DB_OPTION );
				self::install();
				$ok = $insert();
			}
			$id = $ok ? (int) $wpdb->insert_id : 0;
			if ( $ok ) {
				self::to_file( $logger, $key, $level, $initiator, $user_id, $user_login, $ip, $xff, $via, $context, $now );
				if ( ! empty( $s['alerts'] ) || ! empty( $s['forward'] ) ) {
					self::dispatch( $id, $s );
				}
			}
			return $id;
		} finally {
			self::$writing = false;
		}
	}

	/**
	 * Give a written event to the alerts and the forwarding (each only when switched on). Read back from the table,
	 * so what is sent is exactly what is kept (with its count, for a failed sign-in counted on an earlier event).
	 *
	 * @param int   $id Event.
	 * @param array $s  Settings.
	 */
	private static function dispatch( $id, array $s ) {
		global $wpdb;
		if ( $id <= 0 ) {
			return;
		}
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::table(), $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( ! $row ) {
			return;
		}
		if ( ! empty( $s['alerts'] ) ) {
			DoctorX_Hardening_Activity_Alerts::consider( $row );
		}
		if ( ! empty( $s['forward'] ) ) {
			DoctorX_Hardening_Activity_Forward::queue( $row );
		}
	}

	/**
	 * Count a repeated event on the newest event of its occasion within the hour (one UPDATE).
	 *
	 * @param string   $occ  The occasion's id.
	 * @param string   $now  Time (UTC).
	 * @param string   $ua   User agent.
	 * @param string   $json Details.
	 * @param string[] $xff  X-Forwarded-For addresses.
	 * @param string   $name The name tried, added to the event's list of names.
	 * @return int|false Rows changed.
	 */
	private static function bump( $occ, $now, $ua, $json, array $xff, $name ) {
		global $wpdb;
		return $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				"UPDATE %i SET count = count + 1, last_at = %s, ua = %s, context = %s, xff = %s,
				names = IF( %s = '' OR FIND_IN_SET( %s, names ) > 0 OR CHAR_LENGTH( names ) > 900, names, IF( names = '', %s, CONCAT( names, ',', %s ) ) )
				WHERE occasions_id = %s AND last_at >= %s ORDER BY last_at DESC, id DESC LIMIT 1",
				self::table(),
				$now,
				mb_substr( $ua, 0, 255 ),
				$json,
				mb_substr( implode( ', ', $xff ), 0, 255 ),
				$name,
				$name,
				$name,
				$name,
				$occ,
				gmdate( 'Y-m-d H:i:s', time() - self::GROUP_WINDOW )
			)
		);
	}

	/**
	 * Has the failed sign-in limit been reached in the last 24 hours? Past it, the attempt is counted in an option
	 * (shown on the settings screen) instead of being recorded.
	 *
	 * @param int $max The limit.
	 * @return bool
	 */
	private static function over_failed_limit( $max ) {
		global $wpdb;
		if ( null === self::$failed_seen ) {
			self::$failed_seen = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(count),0) FROM %i WHERE logger = 'SimpleUserLogger' AND message_key IN ('user_login_failed','user_unknown_login_failed') AND last_at >= %s", self::table(), gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		if ( self::$failed_seen >= $max ) {
			update_option( 'doctorx_hardening_activity_failed_skipped', (int) get_option( 'doctorx_hardening_activity_failed_skipped', 0 ) + 1, false );
			return true;
		}
		++self::$failed_seen;
		return false;
	}

	/**
	 * Record an event at a given time (manual entries with a date in the past; backfill). Only this plugin's own code
	 * sets a date: an event sent by other code is always dated now, as before.
	 *
	 * @param string $utc     Y-m-d H:i:s in UTC.
	 * @param string $logger  Logger.
	 * @param string $key     Message key.
	 * @param string $level   Level.
	 * @param array  $context Details.
	 * @return int
	 */
	public static function log_at( $utc, $logger, $key, $level = 'info', array $context = array() ) {
		$ts       = strtotime( (string) $utc . ' UTC' );
		self::$at = $ts ? gmdate( 'Y-m-d H:i:s', min( $ts, time() ) ) : null;
		$id       = self::log( $logger, $key, $level, $context );
		self::$at = null;
		return $id;
	}

	/** The optional copy of the event in today's log file. */
	private static function to_file( $logger, $key, $level, $initiator, $user_id, $user_login, $ip, $xff, $via, array $context, $now ) {
		if ( empty( self::settings()['file'] ) ) {
			return;
		}
		DoctorX_Hardening_Activity_Origin::to_file(
			(object) array(
				'logger'      => $logger,
				'message_key' => $key,
				'message'     => self::template( $logger, $key ),
				'level'       => $level,
				'initiator'   => $initiator,
				'user_id'     => $user_id,
				'user_login'  => $user_login,
				'ip'          => $ip,
				'xff'         => implode( ', ', $xff ),
				'via'         => $via,
				'context'     => wp_json_encode( $context ),
				'last_at'     => $now,
			)
		);
	}

	/**
	 * Text without control characters (C0 except tab, line feed and carriage return; DEL; C1) and without bytes
	 * that are not UTF-8: what XML 1.0 and a terminal can take.
	 *
	 * @param string $s Text.
	 * @return string
	 */
	public static function clean( $s ) {
		$s = (string) $s;
		if ( function_exists( 'wp_check_invalid_utf8' ) ) {
			$s = wp_check_invalid_utf8( $s, true );
		}
		return (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]|\xC2[\x80-\x9F]|\xEF\xBF[\xBE\xBF]/', '', $s );
	}

	/**
	 * clean() on every string of an array, at any depth (keys too).
	 *
	 * @param mixed $v Value.
	 * @return mixed
	 */
	public static function clean_deep( $v ) {
		if ( is_string( $v ) ) {
			return self::clean( $v );
		}
		if ( is_array( $v ) ) {
			$out = array();
			foreach ( $v as $k => $x ) {
				$out[ is_string( $k ) ? self::clean( $k ) : $k ] = self::clean_deep( $x );
			}
			return $out;
		}
		return $v;
	}

	/**
	 * Is this detail an address (shown, searched and downloaded only by those who may see addresses)?
	 *
	 * @param string $key Detail name.
	 * @return bool
	 */
	public static function is_ip_key( $key ) {
		$key = (string) $key;
		if ( 0 === strpos( $key, '_server_' ) ) {
			return false === strpos( $key, 'referer' ) && false === strpos( $key, 'user_agent' );
		}
		return (bool) preg_match( '/(_ip$|_ip_|^ip$|_cli_ssh|_IP$|remote_addr|forwarded)/i', $key );
	}

	/**
	 * An event's details without the addresses.
	 *
	 * @param array $ctx Details.
	 * @return array
	 */
	public static function without_ips( array $ctx ) {
		foreach ( array_keys( $ctx ) as $k ) {
			if ( self::is_ip_key( $k ) ) {
				unset( $ctx[ $k ] );
			}
		}
		return $ctx;
	}

	/** @return string[] The reactions offered: Simple History's 👍, and the ones its Premium adds. */
	public static function reaction_types() {
		/**
		 * The reactions people can give an event.
		 *
		 * @param string[] $types type => emoji.
		 */
		return (array) apply_filters( 'doctorx_hardening_activity_reaction_types', array( 'thumbsup' => '👍', 'heart' => '❤️', 'tada' => '🎉', 'rocket' => '🚀', 'eyes' => '👀' ) );
	}

	/**
	 * May the current person see this event (open the record, and read its kind)?
	 *
	 * @param object $row Event.
	 * @return bool
	 */
	public static function can_read( $row ) {
		if ( ! $row || ! current_user_can( self::view_cap() ) ) {
			return false;
		}
		$l = self::readable_loggers();
		return true === $l || in_array( (string) $row->logger, (array) $l, true );
	}

	/**
	 * Add or take back the current person's reaction to an event. Kept on the event as "_reactions":
	 * { type: [ user ids ] }, as Simple History keeps it.
	 *
	 * @param int    $id   Event.
	 * @param string $type thumbsup, heart, ...
	 * @param bool   $add  Add (true) or take back (false).
	 * @return bool|WP_Error
	 */
	public static function react( $id, $type, $add = true ) {
		global $wpdb;
		if ( empty( self::settings()['reactions'] ) ) {
			return new WP_Error( 'reactions_off', __( 'Reactions are switched off.', 'doctorx-hardening' ) );
		}
		if ( ! isset( self::reaction_types()[ $type ] ) ) {
			return new WP_Error( 'reaction_type', __( 'There is no such reaction.', 'doctorx-hardening' ) );
		}
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', self::table(), (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$me  = get_current_user_id();
		if ( ! $me || ! self::can_read( $row ) ) {
			return new WP_Error( 'reaction_denied', __( 'You may not react to this event.', 'doctorx-hardening' ) );
		}
		$ctx = self::context( $row );
		$r   = isset( $ctx['_reactions'] ) ? ( is_array( $ctx['_reactions'] ) ? $ctx['_reactions'] : json_decode( (string) $ctx['_reactions'], true ) ) : array();
		$r   = is_array( $r ) ? $r : array();
		$ids = isset( $r[ $type ] ) ? array_map( 'intval', (array) $r[ $type ] ) : array();
		$ids = $add ? array_values( array_unique( array_merge( $ids, array( $me ) ) ) ) : array_values( array_diff( $ids, array( $me ) ) );
		if ( $ids ) {
			$r[ $type ] = $ids;
		} else {
			unset( $r[ $type ] );
		}
		if ( $r ) {
			$ctx['_reactions'] = $r;
		} else {
			unset( $ctx['_reactions'] );
		}
		return false !== $wpdb->update( self::table(), array( 'context' => wp_json_encode( $ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) ), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Pin an event to the top of the record, or unpin it (administrators; Simple History's "Stick event to top").
	 *
	 * @param int  $id  Event.
	 * @param bool $pin Pin (true) or unpin.
	 * @return bool
	 */
	public static function stick( $id, $pin = true ) {
		global $wpdb;
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( self::view_cap() ) ) {
			return false;
		}
		return (bool) $wpdb->update( self::table(), array( 'sticky' => $pin ? 1 : 0 ), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** @return bool Is this a REST API request? */
	public static function is_rest() {
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ) : '';
		$pre = '/' . trim( (string) rest_get_url_prefix(), '/' ) . '/';
		return '' !== $uri && false !== strpos( $uri, $pre );
	}

	/** @return string[] The request headers that may carry the visitor's address behind a proxy (Simple History's list). */
	public static function forward_headers() {
		/**
		 * The headers that may carry a visitor's address when the site is behind a proxy or load balancer.
		 *
		 * @param string[] $headers $_SERVER keys.
		 */
		return (array) apply_filters( 'doctorx_hardening_activity_ip_headers', array( 'HTTP_CLIENT_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED' ) );
	}

	/**
	 * An address as it is kept: whole, or without its last part (192.0.2.x; IPv6 keeps its first half), by the
	 * setting. Anything that is not an address is kept as nothing.
	 *
	 * @param string $ip         What came in.
	 * @param bool   $public_only Only a public address (for the forwarding headers, which anybody can send).
	 * @return string
	 */
	public static function ip( $ip, $public_only = false ) {
		// ::ffff:203.0.113.9 as 203.0.113.9 (else every IPv4 visitor is kept as "::" and private ranges count as public),
		// and a forwarding header's port (203.0.113.9:51234) left off, as the sign-in guard reads them.
		$ip = class_exists( 'DoctorX_Hardening_Guard' ) ? DoctorX_Hardening_Guard::plain( $ip, $public_only ) : trim( (string) $ip );
		if ( $public_only ) {
			$ok = filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		} else {
			$ok = filter_var( $ip, FILTER_VALIDATE_IP );
		}
		if ( false === $ok ) {
			return '';
		}
		if ( 'full' === self::settings()['ip'] ) {
			return $ip;
		}
		if ( false !== strpos( $ip, ':' ) ) {
			$packed = inet_pton( $ip );
			if ( false === $packed ) {
				return '';
			}
			return (string) inet_ntop( substr( $packed, 0, 8 ) . str_repeat( "\0", 8 ) );
		}
		return preg_replace( '/\.\d+$/', '.x', $ip );
	}

	/**
	 * A web address with the values of query fields that may hold a secret replaced.
	 *
	 * @param string $url Address.
	 * @return string
	 */
	public static function mask_query( $url ) {
		return (string) preg_replace( '/([?&](?:pass(?:word)?|pwd|token|access_token|secret|session|sid|api_key|apikey|auth|key)=)[^&#]*/i', '$1***', (string) $url );
	}

	/* ------------------------------------------------------------------ reading */

	/**
	 * Find events.
	 *
	 * @param array $args from, to (Y-m-d, the website's own days), level, logger, user (id or login),
	 *                    initiator, search, ip, object_type, object_id, page (1-based), per_page, id, loggers
	 *                    (the ones the reader may see, or true for all). level, logger, initiator, object_type,
	 *                    via and message_key take one value or a list.
	 * @return array { rows: object[], total: int }
	 */
	public static function query( array $args ) {
		global $wpdb;
		// Each filter is a fixed piece of the SQL below that lets every event through while the filter is unused
		// ("%d = 0 OR ..." with 0, which the database drops before reading). Lists (IN, words, pairs) get one
		// placeholder or one piece per item. Every value goes through prepare().
		// An id given as anything (even text that is no number, which counts as 0) is a filter, as before.
		$id_on = ! empty( $args['id'] );
		$id    = $id_on ? (int) $args['id'] : 0;
		$tz    = wp_timezone();
		$day   = array(
			'from' => '',
			'to'   => '',
		);
		foreach ( array( 'from', 'to' ) as $k ) {
			if ( empty( $args[ $k ] ) || ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $args[ $k ] ) ) {
				continue;
			}
			try {
				$d = new DateTimeImmutable( (string) $args[ $k ] . ' 00:00:00', $tz );
			} catch ( Exception $e ) {
				continue;
			}
			if ( 'to' === $k ) {
				$d = $d->modify( '+1 day' );
			}
			$day[ $k ] = $d->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' );
		}
		// Column lists: [ 0 or 1 (used), values (one '' while unused, so the list is never empty) ].
		$in = array();
		foreach ( array( 'level', 'logger', 'initiator', 'object_type', 'via', 'message_key' ) as $col ) {
			$list       = isset( $args[ $col ] ) && ( is_array( $args[ $col ] ) || '' !== (string) $args[ $col ] ) ? array_values( array_filter( array_map( 'strval', (array) $args[ $col ] ), 'strlen' ) ) : array();
			$in[ $col ] = $list ? array( 1, $list ) : array( 0, array( '' ) );
		}
		$not = array();
		foreach ( array( 'exclude_level' => 'level', 'exclude_logger' => 'logger', 'exclude_initiator' => 'initiator' ) as $k => $col ) {
			$list        = ! empty( $args[ $k ] ) ? array_values( array_filter( array_map( 'strval', is_array( $args[ $k ] ) ? $args[ $k ] : explode( ',', (string) $args[ $k ] ) ), 'strlen' ) ) : array();
			$not[ $col ] = $list ? array( 1, $list ) : array( 0, array( '' ) );
		}
		$sticky    = isset( $args['sticky'] ) && '' !== (string) $args['sticky'];
		$object_on = ! empty( $args['object_id'] );
		$object_id = $object_on ? (int) $args['object_id'] : 0;
		$user      = isset( $args['user'] ) ? (string) $args['user'] : '';
		$user_id   = '' !== $user && ctype_digit( $user );
		$ip        = ! empty( $args['ip'] ) ? (string) $args['ip'] : '';
		$ips       = isset( $args['ips'] ) ? (bool) $args['ips'] : self::can_see_ips();
		if ( '' !== $ip && ! $ips ) {
			return array( 'rows' => array(), 'total' => 0 );
		}
		// Words to find: with addresses (the details hold addresses), or without them for somebody who may not see
		// addresses and so cannot find events by them either. One of the two lists is empty.
		$find = array(
			'all'  => array(),
			'some' => array(),
		);
		if ( isset( $args['search'] ) && '' !== trim( (string) $args['search'] ) ) {
			foreach ( preg_split( '/\s+/', trim( (string) $args['search'] ) ) as $word ) {
				$find[ $ips ? 'all' : 'some' ][] = '%' . $wpdb->esc_like( $word ) . '%';
			}
		}
		// 0.5.0: events after an id (new since a look), an address range, and the "leave out" filters (Simple History's
		// exclude_* search options). None of these is set by anything 0.4 offered.
		$after = ! empty( $args['after_id'] ) ? (int) $args['after_id'] : 0;
		$range = array( 0, 0, '', '' );
		if ( ! empty( $args['subnet'] ) ) {
			if ( ! $ips ) {
				return array( 'rows' => array(), 'total' => 0 );
			}
			$r = self::cidr_range( (string) $args['subnet'] );
			if ( ! $r ) {
				return array( 'rows' => array(), 'total' => 0 );
			}
			$range = array( 1, strlen( $r[0] ) / 2, $r[0], $r[1] );
		}
		$leave = array(
			'all'  => array(),
			'some' => array(),
		);
		if ( isset( $args['exclude_search'] ) && '' !== trim( (string) $args['exclude_search'] ) ) {
			foreach ( preg_split( '/\s+/', trim( (string) $args['exclude_search'] ) ) as $word ) {
				$leave[ $ips ? 'all' : 'some' ][] = '%' . $wpdb->esc_like( $word ) . '%';
			}
		}
		$pairs = array();
		if ( ! empty( $args['exclude_message'] ) ) {
			foreach ( is_array( $args['exclude_message'] ) ? $args['exclude_message'] : explode( ',', (string) $args['exclude_message'] ) as $m ) {
				$m = explode( ':', trim( (string) $m ), 2 );
				if ( 2 === count( $m ) ) {
					$pairs[] = $m;
				}
			}
		}
		$no_users = ! empty( $args['exclude_user'] ) ? array_values( array_filter( array_map( 'intval', is_array( $args['exclude_user'] ) ? $args['exclude_user'] : explode( ',', (string) $args['exclude_user'] ) ) ) ) : array();
		$no_users = $no_users ? array( 1, $no_users ) : array( 0, array( 0 ) );
		$loggers  = isset( $args['loggers'] ) ? $args['loggers'] : self::readable_loggers();
		if ( true === $loggers ) {
			$loggers = array( 0, array( '' ) );
		} else {
			$loggers = array_values( array_map( 'strval', (array) $loggers ) );
			if ( ! $loggers ) {
				return array( 'rows' => array(), 'total' => 0 );
			}
			$loggers = array( 1, $loggers );
		}
		// The values, in the order of the placeholders below.
		$vals = array( self::table(), $id_on ? 1 : 0, $id, $day['from'], $day['from'], $day['to'], $day['to'] );
		foreach ( $in as $c ) {
			$vals = array_merge( $vals, array( $c[0] ), $c[1] );
		}
		$vals = array_merge(
			$vals,
			array( $sticky ? 1 : 0, $sticky ? (int) (bool) $args['sticky'] : 0, $object_on ? 1 : 0, $object_id ),
			array( $user_id ? 1 : 0, $user_id ? (int) $user : 0, '' !== $user && ! $user_id ? 1 : 0, $user ),
			array( '' !== $ip ? 1 : 0, $ip, '%' . $wpdb->esc_like( $ip ) . '%' )
		);
		foreach ( $find['all'] as $like ) {
			$vals = array_merge( $vals, array_fill( 0, 7, $like ) );
		}
		foreach ( $find['some'] as $like ) {
			$vals = array_merge( $vals, array_fill( 0, 4, $like ) );
		}
		$vals = array_merge( $vals, array( $after, $after ), $range );
		foreach ( $leave['all'] as $like ) {
			$vals = array_merge( $vals, array_fill( 0, 5, $like ) );
		}
		foreach ( $leave['some'] as $like ) {
			$vals = array_merge( $vals, array_fill( 0, 4, $like ) );
		}
		foreach ( $not as $c ) {
			$vals = array_merge( $vals, array( $c[0] ), $c[1] );
		}
		foreach ( $pairs as $m ) {
			$vals = array_merge( $vals, $m );
		}
		$vals  = array_merge( $vals, array( $no_users[0] ), $no_users[1], array( $loggers[0] ), $loggers[1] );
		$per   = isset( $args['per_page'] ) ? max( 1, min( 5000, (int) $args['per_page'] ) ) : 20;
		$page  = isset( $args['page'] ) ? max( 1, (int) $args['page'] ) : 1;
		$total = -1;
		// The count is skipped where nobody reads it (the admin bar and the dashboard box show only the newest).
		// The two queries have the same WHERE. A count by the period, the kinds of event, a person's id, pinned events
		// or "new since an id" alone is read from that column's index only (count_on_index()).
		$only = ! $id_on && ! $in['level'][0] && ! $in['initiator'][0] && ! $in['object_type'][0] && ! $in['via'][0] && ! $in['message_key'][0]
			&& ! $object_on && ( '' === $user || $user_id ) && '' === $ip && ! $find['all'] && ! $find['some'] && ! $range[0]
			&& ! $leave['all'] && ! $leave['some'] && ! $not['level'][0] && ! $not['logger'][0] && ! $not['initiator'][0] && ! $pairs && ! $no_users[0];
		if ( ( ! isset( $args['count'] ) || false !== $args['count'] ) && $only ) {
			$total = self::count_on_index( $day, $after, $in['logger'], $loggers, $user_id ? (int) $user : -1, $sticky ? (int) (bool) $args['sticky'] : -1 );
		}
		if ( ( ! isset( $args['count'] ) || false !== $args['count'] ) && -1 === $total ) {
			$total = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE ( %d = 0 OR id = %d ) AND ( %s = \'\' OR last_at >= %s ) AND ( %s = \'\' OR last_at < %s )'
					. ' AND ( %d = 0 OR level IN (' . implode( ',', array_fill( 0, count( $in['level'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $in['logger'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR initiator IN (' . implode( ',', array_fill( 0, count( $in['initiator'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR object_type IN (' . implode( ',', array_fill( 0, count( $in['object_type'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR via IN (' . implode( ',', array_fill( 0, count( $in['via'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR message_key IN (' . implode( ',', array_fill( 0, count( $in['message_key'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR sticky = %d ) AND ( %d = 0 OR object_id = %d )'
					. ' AND ( %d = 0 OR user_id = %d ) AND ( %d = 0 OR user_login = %s )'
					. ' AND ( %d = 0 OR ip = %s OR xff LIKE %s )'
					. implode( '', array_fill( 0, count( $find['all'] ), ' AND ( message LIKE %s OR object_name LIKE %s OR user_login LIKE %s OR names LIKE %s OR ip LIKE %s OR xff LIKE %s OR context LIKE %s )' ) )
					. implode( '', array_fill( 0, count( $find['some'] ), ' AND ( message LIKE %s OR object_name LIKE %s OR user_login LIKE %s OR names LIKE %s )' ) )
					. ' AND ( %d = 0 OR id > %d )'
					. ' AND ( %d = 0 OR ( LENGTH( INET6_ATON( REPLACE( ip, \'.x\', \'.0\' ) ) ) = %d AND INET6_ATON( REPLACE( ip, \'.x\', \'.0\' ) ) BETWEEN UNHEX( %s ) AND UNHEX( %s ) ) )'
					. implode( '', array_fill( 0, count( $leave['all'] ), ' AND ( message NOT LIKE %s AND object_name NOT LIKE %s AND user_login NOT LIKE %s AND names NOT LIKE %s AND context NOT LIKE %s )' ) )
					. implode( '', array_fill( 0, count( $leave['some'] ), ' AND ( message NOT LIKE %s AND object_name NOT LIKE %s AND user_login NOT LIKE %s AND names NOT LIKE %s )' ) )
					. ' AND ( %d = 0 OR level NOT IN (' . implode( ',', array_fill( 0, count( $not['level'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR logger NOT IN (' . implode( ',', array_fill( 0, count( $not['logger'][1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR initiator NOT IN (' . implode( ',', array_fill( 0, count( $not['initiator'][1] ), '%s' ) ) . ') )'
					. implode( '', array_fill( 0, count( $pairs ), ' AND NOT ( logger = %s AND message_key = %s )' ) )
					. ' AND ( %d = 0 OR user_id NOT IN (' . implode( ',', array_fill( 0, count( $no_users[1] ), '%d' ) ) . ') )'
					. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $loggers[1] ), '%s' ) ) . ') )',
					$vals
				)
			);
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				'SELECT * FROM %i WHERE ( %d = 0 OR id = %d ) AND ( %s = \'\' OR last_at >= %s ) AND ( %s = \'\' OR last_at < %s )'
				. ' AND ( %d = 0 OR level IN (' . implode( ',', array_fill( 0, count( $in['level'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $in['logger'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR initiator IN (' . implode( ',', array_fill( 0, count( $in['initiator'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR object_type IN (' . implode( ',', array_fill( 0, count( $in['object_type'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR via IN (' . implode( ',', array_fill( 0, count( $in['via'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR message_key IN (' . implode( ',', array_fill( 0, count( $in['message_key'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR sticky = %d ) AND ( %d = 0 OR object_id = %d )'
				. ' AND ( %d = 0 OR user_id = %d ) AND ( %d = 0 OR user_login = %s )'
				. ' AND ( %d = 0 OR ip = %s OR xff LIKE %s )'
				. implode( '', array_fill( 0, count( $find['all'] ), ' AND ( message LIKE %s OR object_name LIKE %s OR user_login LIKE %s OR names LIKE %s OR ip LIKE %s OR xff LIKE %s OR context LIKE %s )' ) )
				. implode( '', array_fill( 0, count( $find['some'] ), ' AND ( message LIKE %s OR object_name LIKE %s OR user_login LIKE %s OR names LIKE %s )' ) )
				. ' AND ( %d = 0 OR id > %d )'
				. ' AND ( %d = 0 OR ( LENGTH( INET6_ATON( REPLACE( ip, \'.x\', \'.0\' ) ) ) = %d AND INET6_ATON( REPLACE( ip, \'.x\', \'.0\' ) ) BETWEEN UNHEX( %s ) AND UNHEX( %s ) ) )'
				. implode( '', array_fill( 0, count( $leave['all'] ), ' AND ( message NOT LIKE %s AND object_name NOT LIKE %s AND user_login NOT LIKE %s AND names NOT LIKE %s AND context NOT LIKE %s )' ) )
				. implode( '', array_fill( 0, count( $leave['some'] ), ' AND ( message NOT LIKE %s AND object_name NOT LIKE %s AND user_login NOT LIKE %s AND names NOT LIKE %s )' ) )
				. ' AND ( %d = 0 OR level NOT IN (' . implode( ',', array_fill( 0, count( $not['level'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR logger NOT IN (' . implode( ',', array_fill( 0, count( $not['logger'][1] ), '%s' ) ) . ') )'
				. ' AND ( %d = 0 OR initiator NOT IN (' . implode( ',', array_fill( 0, count( $not['initiator'][1] ), '%s' ) ) . ') )'
				. implode( '', array_fill( 0, count( $pairs ), ' AND NOT ( logger = %s AND message_key = %s )' ) )
				. ' AND ( %d = 0 OR user_id NOT IN (' . implode( ',', array_fill( 0, count( $no_users[1] ), '%d' ) ) . ') )'
				. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $loggers[1] ), '%s' ) ) . ') )'
				. ' ORDER BY last_at DESC, id DESC LIMIT %d OFFSET %d',
				array_merge( $vals, array( $per, ( $page - 1 ) * $per ) )
			)
		);
		return array( 'rows' => is_array( $rows ) ? $rows : array(), 'total' => $total );
	}

	/**
	 * query()'s count when its only filters are the period, "new since an id", the kinds of event, a person's id or
	 * pinned events: one fixed query for each of these that names only the columns of one index (last_at, logger_at,
	 * user_at or sticky), so the database counts from that index without reading the events.
	 *
	 * @param array $day     from, to: UTC times, '' while unused.
	 * @param int   $after   Events after this id (0 = all).
	 * @param array $logger  The logger filter: [ 0 or 1 (used), values ].
	 * @param array $loggers The kinds of event the reader may see: [ 0 or 1 (used), values ].
	 * @param int   $user_id A person's id, -1 while unused.
	 * @param int   $sticky  1 or 0 for pinned or not, -1 while unused.
	 * @return int The count, or -1 when another query has to count.
	 */
	private static function count_on_index( array $day, $after, array $logger, array $loggers, $user_id, $sticky ) {
		global $wpdb;
		$dates = '' !== $day['from'] || '' !== $day['to'];
		$kinds = $logger[0] || $loggers[0];
		if ( $user_id >= 0 ) {
			if ( $kinds || $sticky >= 0 ) {
				return -1;
			}
			return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE user_id = %d AND ( %s = \'\' OR last_at >= %s ) AND ( %s = \'\' OR last_at < %s ) AND ( %d = 0 OR id > %d )',
					self::table(),
					$user_id,
					$day['from'],
					$day['from'],
					$day['to'],
					$day['to'],
					$after,
					$after
				)
			);
		}
		if ( $sticky >= 0 ) {
			if ( $kinds || $dates ) {
				return -1;
			}
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE sticky = %d AND ( %d = 0 OR id > %d )', self::table(), $sticky, $after, $after ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		if ( $kinds ) {
			return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE ( %s = \'\' OR last_at >= %s ) AND ( %s = \'\' OR last_at < %s ) AND ( %d = 0 OR id > %d )'
					. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $logger[1] ), '%s' ) ) . ') )'
					. ' AND ( %d = 0 OR logger IN (' . implode( ',', array_fill( 0, count( $loggers[1] ), '%s' ) ) . ') )',
					array_merge( array( self::table(), $day['from'], $day['from'], $day['to'], $day['to'], $after, $after, $logger[0] ), $logger[1], array( $loggers[0] ), $loggers[1] )
				)
			);
		}
		if ( $after && ! $dates ) {
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE id > %d', self::table(), $after ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		if ( $dates ) {
			return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE ( %s = \'\' OR last_at >= %s ) AND ( %s = \'\' OR last_at < %s ) AND ( %d = 0 OR id > %d )',
					self::table(),
					$day['from'],
					$day['from'],
					$day['to'],
					$day['to'],
					$after,
					$after
				)
			);
		}
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * The first and last address of a range ("203.0.113.0/24", "2001:db8::/32", or a bare address), as hex, for
	 * comparing with INET6_ATON(). IPv4 gives 4 bytes, IPv6 16.
	 *
	 * @param string $cidr Range.
	 * @return array{0:string,1:string}|null
	 */
	public static function cidr_range( $cidr ) {
		$parts = explode( '/', trim( (string) $cidr ), 2 );
		$bin   = filter_var( $parts[0], FILTER_VALIDATE_IP ) ? inet_pton( $parts[0] ) : false;
		if ( false === $bin ) {
			return null;
		}
		$bits = strlen( $bin ) * 8;
		$len  = isset( $parts[1] ) && '' !== $parts[1] ? (int) $parts[1] : $bits;
		if ( $len < 0 || $len > $bits || ( isset( $parts[1] ) && ! ctype_digit( $parts[1] ) ) ) {
			return null;
		}
		$lo = '';
		$hi = '';
		for ( $i = 0; $i < strlen( $bin ); $i++ ) {
			$keep = max( 0, min( 8, $len - $i * 8 ) );
			$mask = $keep ? ( 0xFF << ( 8 - $keep ) ) & 0xFF : 0;
			$b    = ord( $bin[ $i ] );
			$lo  .= chr( $b & $mask );
			$hi  .= chr( ( $b & $mask ) | ( ~$mask & 0xFF ) );
		}
		return array( bin2hex( $lo ), bin2hex( $hi ) );
	}

	/**
	 * An event's details as an array.
	 *
	 * @param object $row Row.
	 * @return array
	 */
	public static function context( $row ) {
		$c = json_decode( (string) $row->context, true );
		return is_array( $c ) ? $c : array();
	}

	/**
	 * The event in words, with the {placeholders} of its message filled from its details (plain text).
	 *
	 * @param object $row Row.
	 * @return string
	 */
	public static function text( $row ) {
		$ctx = self::context( $row );
		$msg = '' !== (string) $row->message ? (string) $row->message : self::template( $row->logger, $row->message_key );
		$out = preg_replace_callback(
			'/\{([a-zA-Z0-9_]+)\}/',
			static function ( $m ) use ( $ctx ) {
				if ( ! array_key_exists( $m[1], $ctx ) ) {
					return $m[0];
				}
				$v = $ctx[ $m[1] ];
				return is_scalar( $v ) ? (string) $v : (string) wp_json_encode( $v );
			},
			$msg
		);
		if ( 'SimpleUserLogger' === $row->logger && ! empty( $ctx['_xmlrpc_request'] ) && false !== strpos( (string) $row->message_key, 'login_failed' ) ) {
			$out .= ' ' . __( '(through XML-RPC)', 'doctorx-hardening' );
		}
		return (string) $out;
	}

	/**
	 * Who did it, in words.
	 *
	 * @param object $row Row.
	 * @return string
	 */
	public static function who( $row ) {
		switch ( (string) $row->initiator ) {
			case 'wp_user':
				$user = $row->user_id ? get_userdata( (int) $row->user_id ) : false;
				if ( $user ) {
					return $user->display_name . ( $user->user_login !== $user->display_name ? ' (' . $user->user_login . ')' : '' );
				}
				return '' !== (string) $row->user_login ? (string) $row->user_login : __( 'A user who no longer exists', 'doctorx-hardening' );
			case 'web_user':
				return __( 'Anonymous web user', 'doctorx-hardening' );
			case 'wp':
				return __( 'WordPress', 'doctorx-hardening' );
			case 'wp_cli':
				return '' !== (string) $row->user_login ? sprintf( /* translators: %s: username */ __( 'WP-CLI as %s', 'doctorx-hardening' ), $row->user_login ) : __( 'WP-CLI', 'doctorx-hardening' );
			default:
				return __( 'Other', 'doctorx-hardening' );
		}
	}

	/** @return array<string,string> The initiators, for the filter. */
	public static function initiators() {
		return array(
			'wp_user'  => __( 'A signed-in user', 'doctorx-hardening' ),
			'web_user' => __( 'Anonymous web user', 'doctorx-hardening' ),
			'wp'       => __( 'WordPress', 'doctorx-hardening' ),
			'wp_cli'   => __( 'WP-CLI', 'doctorx-hardening' ),
			'other'    => __( 'Other', 'doctorx-hardening' ),
		);
	}

	/** @return array<string,string> The levels, for the filter. */
	public static function levels() {
		return array(
			'emergency' => __( 'Emergency', 'doctorx-hardening' ),
			'alert'     => __( 'Alert', 'doctorx-hardening' ),
			'critical'  => __( 'Critical', 'doctorx-hardening' ),
			'error'     => __( 'Error', 'doctorx-hardening' ),
			'warning'   => __( 'Warning', 'doctorx-hardening' ),
			'notice'    => __( 'Notice', 'doctorx-hardening' ),
			'info'      => __( 'Info', 'doctorx-hardening' ),
			'debug'     => __( 'Debug', 'doctorx-hardening' ),
		);
	}

	/**
	 * A stored UTC time in the website's own time zone.
	 *
	 * @param string $utc    Y-m-d H:i:s in UTC.
	 * @param string $format Format ('' = the site's date and time formats).
	 * @return string
	 */
	public static function when( $utc, $format = '' ) {
		$ts = strtotime( (string) $utc . ' UTC' );
		if ( ! $ts ) {
			return '';
		}
		return wp_date( '' !== $format ? $format : get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $ts, wp_timezone() );
	}

	/* ------------------------------------------------------------------ keeping */

	/** The daily job: remove what is past its days (in batches), and send the weekly report when it is due. */
	public static function daily() {
		self::purge();
		if ( ! empty( self::settings()['core_files'] ) ) {
			DoctorX_Hardening_Activity_Core_Files::run();
		}
		DoctorX_Hardening_Activity_Extras::maybe_report();
	}

	/**
	 * Remove events older than the kept days, 1,000 at a time (up to 200 batches a run), and record how many.
	 *
	 * @return int How many were removed.
	 */
	public static function purge() {
		global $wpdb;
		$days = (int) self::settings()['keep_days'];
		if ( $days <= 0 ) {
			return 0; // 0 = keep everything.
		}
		$before = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$total  = 0;
		$until  = microtime( true ) + (float) apply_filters( 'doctorx_hardening_activity_purge_seconds', 20 );
		// Batches of 1,000 until nothing old is left, or for 20 seconds; what is left then is taken by a follow-up run
		// in five minutes (a flood from many addresses can leave more than one run takes).
		while ( true ) {
			$n = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE last_at < %s ORDER BY id LIMIT 1000', self::table(), $before ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$total += $n;
			if ( $n < 1000 ) {
				break;
			}
			if ( microtime( true ) > $until ) {
				if ( ! wp_next_scheduled( self::MORE_HOOK ) ) {
					wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, self::MORE_HOOK );
				}
				break;
			}
		}
		DoctorX_Hardening_Activity_Origin::purge_files( $days );
		if ( $total > 0 ) {
			self::log(
				self::OWN,
				'purged_events',
				'info',
				array(
					'_initiator' => 'wp',
					'num_rows'   => $total,
					'days'       => $days,
				)
			);
		}
		return $total;
	}
}

