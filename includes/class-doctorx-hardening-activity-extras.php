<?php
/**
 * The activity record's other ways in and out: the RSS feed opened with a secret, the weekly email, the REST API,
 * WP-CLI commands, WordPress's personal data export and erase tools, the suggested privacy policy text, the daily
 * check of WordPress's own files, and a logging API for other code (including the one Simple History offers, so
 * code written for Simple History keeps recording when Simple History is gone).
 *
 * Hooked only while the record is on.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Extras {

	const FEED_ARG = 'drxh_activity_feed';

	/** The feed's address before 0.6.7 (readers already subscribed keep it). */
	const OLD_FEED_ARG = 'drx_activity_feed';

	/**
	 * Set once the feed's secret moved out of its address (0.7.2): the secret that was in the address, and so in
	 * access logs, was replaced then.
	 */
	const MOVED = 'doctorx_hardening_activity_feed_moved';

	public static function init() {
		if ( '1' !== get_option( self::MOVED ) ) {
			self::move_secret();
		}
		// The feed is asked for with ?drxh_activity_feed (its secret comes in a header): a look at $_GET, no query, on every other request.
		// A feed reader is not signed in and has no form: only whether the argument is there is looked at, feed() checks the secret.
		if ( isset( $_GET[ self::FEED_ARG ] ) || isset( $_GET[ self::OLD_FEED_ARG ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			add_action( 'init', array( __CLASS__, 'feed' ), 1 );
		}
		add_action( 'rest_api_init', array( __CLASS__, 'rest' ) );
		add_action( 'rest_api_init', array( __CLASS__, 'rest_more' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'erasers' ) );
		add_action( 'admin_init', array( __CLASS__, 'privacy_text' ) );
		add_action( 'doctorx_hardening_activity_log', array( __CLASS__, 'api_log' ), 10, 4 );
		add_action( 'doctorx_hardening_activity_pause', array( 'DoctorX_Hardening_Activity_Origin', 'pause' ) );
		add_action( 'doctorx_hardening_activity_resume', array( 'DoctorX_Hardening_Activity_Origin', 'resume' ) );
		if ( ! class_exists( 'Simple_History\\Simple_History', false ) && ! defined( 'SIMPLE_HISTORY_VERSION' ) ) {
			// Code written for Simple History ("do_action( 'simple_history_log', ... )") keeps being recorded.
			add_action( 'simple_history_log', array( __CLASS__, 'sh_log' ), 10, 3 );
			add_action( 'simple_history/pause', array( 'DoctorX_Hardening_Activity_Origin', 'pause' ) );
			add_action( 'simple_history/resume', array( 'DoctorX_Hardening_Activity_Origin', 'resume' ) );
			foreach ( array( 'emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug' ) as $level ) {
				add_action( 'simple_history_log_' . $level, static function ( $message, $context = array() ) use ( $level ) {
					DoctorX_Hardening_Activity_Extras::sh_log( $message, $context, $level );
				}, 10, 2 );
			}
		}
		if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
			WP_CLI::add_command( 'doctorx-hardening activity', 'DoctorX_Hardening_Activity_CLI' );
			WP_CLI::add_command( 'drx-activity', 'DoctorX_Hardening_Activity_CLI' ); // The command's name before 0.6.7, for scripts that use it.
		}
	}

	/* ------------------------------------------------------------------ logging API */

	/**
	 * do_action( 'doctorx_hardening_activity_log', 'Message with {placeholders}', $context, 'info', 'MyLogger' )
	 */
	public static function api_log( $message, $context = array(), $level = 'info', $logger = 'SimpleLogger' ) {
		$context = is_array( $context ) ? $context : array();
		$key     = isset( $context['_message_key'] ) ? (string) $context['_message_key'] : 'custom';
		$id      = DoctorX_Hardening_Activity::log( (string) $logger, $key, (string) $level, $context );
		self::set_message( $id, (string) $message );
	}

	/** Simple History's API: do_action( 'simple_history_log', $message, $context, $level ). */
	public static function sh_log( $message, $context = array(), $level = 'info' ) {
		$id = DoctorX_Hardening_Activity::log( 'SimpleLogger', 'custom', in_array( $level, array_keys( DoctorX_Hardening_Activity::levels() ), true ) ? $level : 'info', is_array( $context ) ? $context : array() );
		self::set_message( $id, (string) $message );
	}

	private static function set_message( $id, $message ) {
		global $wpdb;
		if ( $id > 0 ) {
			$wpdb->update( DoctorX_Hardening_Activity::table(), array( 'message' => mb_substr( $message, 0, 255 ) ), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
	}

	/* ------------------------------------------------------------------ feed */

	/** @return string A new secret: 20 lower-case letters (as Simple History's). */
	public static function make_secret() {
		$s = '';
		for ( $i = 0; $i < 20; $i++ ) {
			$s .= chr( random_int( 97, 122 ) );
		}
		return $s;
	}

	public static function new_secret() {
		$s               = DoctorX_Hardening_Activity::settings();
		$s['rss_secret'] = self::make_secret();
		DoctorX_Hardening_Activity_Admin::save_own( $s );
	}

	/**
	 * Once: until 0.7.2 the secret was part of the feed's address, so web server logs and proxies kept it. That
	 * secret is replaced, so a copy of it in a log opens nothing.
	 */
	public static function move_secret() {
		if ( '' !== (string) DoctorX_Hardening_Activity::settings()['rss_secret'] ) {
			self::new_secret();
		}
		update_option( self::MOVED, '1', true );
	}

	/** @return string The feed's address. It holds no secret: the secret is sent in a header. */
	public static function feed_url() {
		return add_query_arg( self::FEED_ARG, '1', home_url( '/' ) );
	}

	/**
	 * The secret the request gives in a header: "Authorization: Bearer <secret>", "X-DoctorX-Feed-Secret: <secret>",
	 * or the password of a feed reader's user name and password (any user name). A secret in the address is not
	 * read: addresses are written to access logs.
	 *
	 * @return string '' when none is given.
	 */
	public static function given_secret() {
		$read = static function ( $k ) {
			return isset( $_SERVER[ $k ] ) && is_string( $_SERVER[ $k ] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ) ) : '';
		};
		if ( '' !== $read( 'HTTP_X_DOCTORX_FEED_SECRET' ) ) {
			return $read( 'HTTP_X_DOCTORX_FEED_SECRET' );
		}
		// A user name and password (WordPress puts them here also when the server hands on only the header).
		if ( '' !== $read( 'PHP_AUTH_PW' ) ) {
			return $read( 'PHP_AUTH_PW' );
		}
		// Some servers hand the header on only under the second name.
		$auth = '' !== $read( 'HTTP_AUTHORIZATION' ) ? $read( 'HTTP_AUTHORIZATION' ) : $read( 'REDIRECT_HTTP_AUTHORIZATION' );
		if ( preg_match( '/^Bearer\s+(\S+)$/i', $auth, $m ) ) {
			return $m[1];
		}
		return '';
	}

	/** @return bool Whether this request may read the feed. */
	public static function feed_allowed() {
		$s     = DoctorX_Hardening_Activity::settings();
		$given = self::given_secret();
		return ! empty( $s['rss'] ) && '' !== (string) $s['rss_secret'] && '' !== $given && hash_equals( (string) $s['rss_secret'], $given );
	}

	/** Serve the feed, or refuse plainly. */
	public static function feed() {
		$s = DoctorX_Hardening_Activity::settings();
		if ( ! self::feed_allowed() ) {
			if ( ! empty( $s['rss'] ) && '' === self::given_secret() ) {
				// No secret given: a feed reader then asks for a user name and password (the password is the secret).
				status_header( 401 );
				header( 'WWW-Authenticate: Basic realm="Activity record", charset="UTF-8"' );
			} else {
				status_header( 403 );
			}
			nocache_headers();
			header( 'Content-Type: text/plain; charset=utf-8' );
			header( 'X-Robots-Tag: noindex, nofollow' );
			echo 'Forbidden';
			exit;
		}
		$args = array( 'per_page' => 30, 'loggers' => true );
		// The feed's own filters, read only after its secret matched (a feed reader has no form, so no nonce). Each is
		// sanitized as it is read, they only choose which events are shown, and nothing is changed.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		foreach ( array( 'level', 'logger', 'initiator', 'search', 'user' ) as $k ) {
			if ( isset( $_GET[ $k ] ) && is_string( $_GET[ $k ] ) ) {
				$args[ $k ] = sanitize_text_field( wp_unslash( $_GET[ $k ] ) );
			}
		}
		if ( isset( $_GET['posts_per_page'] ) ) {
			$args['per_page'] = max( 1, min( 100, absint( $_GET['posts_per_page'] ) ) );
		}
		$res = DoctorX_Hardening_Activity::query( $args );
		if ( ! empty( $s['json_feed'] ) && isset( $_GET['format'] ) && 'json' === sanitize_key( wp_unslash( $_GET['format'] ) ) ) {
			self::json_feed( $res['rows'] );
		}
		// phpcs:enable
		status_header( 200 );
		nocache_headers();
		header( 'Content-Type: application/rss+xml; charset=utf-8' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		$x = static function ( $s ) {
			// Only characters XML 1.0 allows: a name typed with a control character in it must not break the feed.
			$s = (string) preg_replace( '/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', DoctorX_Hardening_Activity::clean( (string) $s ) );
			return htmlspecialchars( $s, ENT_XML1 | ENT_QUOTES, 'UTF-8' );
		};
		echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
		echo '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>';
		/* translators: %s: site name */
		echo '<title>' . $x( sprintf( __( 'Activity record for %s', 'doctorx-hardening' ), get_bloginfo( 'name' ) ) ) . '</title>'; // phpcs:ignore WordPress.Security.EscapeOutput -- escaped for XML.
		echo '<description>' . $x( __( 'Who did what on the website', 'doctorx-hardening' ) ) . '</description>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<link>' . $x( home_url( '/' ) ) . '</link>'; // phpcs:ignore WordPress.Security.EscapeOutput
		echo '<atom:link href="' . $x( self::feed_url() ) . '" rel="self" type="application/rss+xml" />'; // phpcs:ignore WordPress.Security.EscapeOutput
		foreach ( $res['rows'] as $r ) {
			$text = DoctorX_Hardening_Activity::text( $r ) . ( (int) $r->count > 1 ? ' × ' . (int) $r->count : '' );
			$desc = DoctorX_Hardening_Activity::who( $r ) . ' · ' . DoctorX_Hardening_Activity::when( $r->last_at ) . ( '' !== (string) $r->ip ? ' · ' . $r->ip : '' ) . ( '' !== (string) $r->xff ? ' (' . $r->xff . ')' : '' ) . ' · ' . DoctorX_Hardening_Activity::logger_name( $r->logger ) . ' · ' . $r->level;
			echo '<item>';
			echo '<title>' . $x( $text ) . '</title>'; // phpcs:ignore WordPress.Security.EscapeOutput
			echo '<description>' . $x( $desc ) . '</description>'; // phpcs:ignore WordPress.Security.EscapeOutput
			echo '<link>' . $x( DoctorX_Hardening_Activity_Admin::url() . '#drx-a-' . (int) $r->id ) . '</link>'; // phpcs:ignore WordPress.Security.EscapeOutput
			echo '<guid isPermaLink="false">' . $x( 'drx-activity-' . (int) $r->id . '-' . (int) $r->count ) . '</guid>'; // phpcs:ignore WordPress.Security.EscapeOutput
			echo '<pubDate>' . $x( gmdate( 'D, d M Y H:i:s', (int) strtotime( $r->last_at . ' UTC' ) ) . ' +0000' ) . '</pubDate>'; // phpcs:ignore WordPress.Security.EscapeOutput
			echo '</item>';
		}
		echo '</channel></rss>';
		exit;
	}

	/**
	 * The record as a JSON Feed 1.1 (https://jsonfeed.org/version/1.1), at the feed's address with
	 * &format=json (Simple History Premium's JSON feed).
	 *
	 * @param object[] $rows Events.
	 */
	private static function json_feed( array $rows ) {
		$items = array();
		foreach ( $rows as $r ) {
			$items[] = array(
				'id'             => 'drx-activity-' . (int) $r->id . '-' . (int) $r->count,
				'url'            => DoctorX_Hardening_Activity_Admin::url() . '#drx-a-' . (int) $r->id,
				'title'          => DoctorX_Hardening_Activity::text( $r ) . ( (int) $r->count > 1 ? ' × ' . (int) $r->count : '' ),
				'content_text'   => DoctorX_Hardening_Activity::who( $r ) . ' · ' . DoctorX_Hardening_Activity::when( $r->last_at ) . ( '' !== (string) $r->ip ? ' · ' . $r->ip : '' ) . ( '' !== (string) $r->xff ? ' (' . $r->xff . ')' : '' ) . ' · ' . DoctorX_Hardening_Activity::logger_name( $r->logger ) . ' · ' . $r->level,
				'date_published' => gmdate( 'c', (int) strtotime( $r->created_at . ' UTC' ) ),
				'date_modified'  => gmdate( 'c', (int) strtotime( $r->last_at . ' UTC' ) ),
				'tags'           => array( (string) $r->logger, (string) $r->level, (string) $r->initiator ),
				'_drx'           => array( 'message_key' => (string) $r->message_key, 'count' => (int) $r->count, 'via' => (string) $r->via ),
			);
		}
		status_header( 200 );
		nocache_headers();
		header( 'Content-Type: application/feed+json; charset=utf-8' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		echo wp_json_encode(
			array(
				'version'       => 'https://jsonfeed.org/version/1.1',
				/* translators: %s: site name */
				'title'         => sprintf( __( 'Activity record for %s', 'doctorx-hardening' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
				'home_page_url' => home_url( '/' ),
				'feed_url'      => add_query_arg( 'format', 'json', self::feed_url() ),
				'description'   => __( 'Who did what on the website', 'doctorx-hardening' ),
				'items'         => $items,
			),
			JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR
		);
		exit;
	}

	/* ------------------------------------------------------------------ weekly email */

	/**
	 * On Mondays (the website's own day), once a week: email a summary of the last seven days.
	 *
	 * @param bool $force Send now whatever the day (tests, "send a test").
	 * @return bool Sent.
	 */
	public static function maybe_report( $force = false ) {
		global $wpdb;
		$s = DoctorX_Hardening_Activity::settings();
		if ( empty( $s['report'] ) && ! $force ) {
			return false;
		}
		$now  = new DateTimeImmutable( 'now', wp_timezone() );
		$week = $now->format( 'o-W' );
		if ( ! $force && ( '1' !== $now->format( 'N' ) || get_option( 'doctorx_hardening_activity_report_week' ) === $week ) ) {
			return false;
		}
		$lines = self::report_lines();
		$to    = '' !== (string) $s['report_to'] ? array_map( 'trim', explode( ',', (string) $s['report_to'] ) ) : array( (string) get_option( 'admin_email' ) );
		if ( is_string( $force ) && is_email( $force ) ) {
			$to = array( $force ); // "Send a test to me" (0.5.0).
		}
		/* translators: %s: site name */
		$sent = wp_mail( $to, sprintf( __( 'Weekly activity on %s', 'doctorx-hardening' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ), implode( "\n", $lines ) );
		if ( ! $force ) {
			update_option( 'doctorx_hardening_activity_report_week', $week, false );
		}
		return (bool) $sent;
	}

	/**
	 * The weekly email's lines (also shown as a preview on the record's "More settings" screen).
	 *
	 * @return string[]
	 */
	public static function report_lines() {
		global $wpdb;
		$s     = DoctorX_Hardening_Activity::settings();
		$table = DoctorX_Hardening_Activity::table();
		$since = gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$kinds  = $wpdb->get_results( $wpdb->prepare( 'SELECT logger, SUM(count) n FROM %i WHERE last_at >= %s GROUP BY logger ORDER BY n DESC, logger ASC', $table, $since ) );
		$keys   = $wpdb->get_results( $wpdb->prepare( "SELECT message_key, SUM(count) n FROM %i WHERE last_at >= %s AND message_key IN ('user_logged_in','user_login_failed','user_unknown_login_failed','user_two_factor_login_failed','post_created','post_updated','attachment_created','plugin_activated','plugin_deactivated','plugin_updated','plugin_bulk_updated','plugin_installed') GROUP BY message_key", $table, $since ), OBJECT_K );
		$people = $wpdb->get_results( $wpdb->prepare( "SELECT user_login, COUNT(*) n FROM %i WHERE last_at >= %s AND user_login <> '' AND initiator = 'wp_user' GROUP BY user_login ORDER BY n DESC, user_login ASC LIMIT 5", $table, $since ) );
		// phpcs:enable
		$n = static function ( $k ) use ( $keys ) {
			return isset( $keys[ $k ] ) ? (int) $keys[ $k ]->n : 0;
		};
		$lines   = array();
		/* translators: %s: site name */
		$lines[] = sprintf( __( 'What happened on %s in the last seven days:', 'doctorx-hardening' ), get_bloginfo( 'name' ) );
		$lines[] = '';
		/* translators: %d: number */
		$lines[] = sprintf( __( 'Sign-ins: %d', 'doctorx-hardening' ), $n( 'user_logged_in' ) );
		/* translators: 1: total, 2: wrong password for a real account, 3: names nobody has, 4: wrong second-step code */
		$lines[] = sprintf( __( 'Failed sign-ins: %1$d (wrong password for a real account %2$d, a name nobody has %3$d, a wrong two-step code %4$d)', 'doctorx-hardening' ), $n( 'user_login_failed' ) + $n( 'user_unknown_login_failed' ) + $n( 'user_two_factor_login_failed' ), $n( 'user_login_failed' ), $n( 'user_unknown_login_failed' ), $n( 'user_two_factor_login_failed' ) );
		/* translators: 1: created, 2: updated */
		$lines[] = sprintf( __( 'Posts and pages: %1$d created, %2$d updated', 'doctorx-hardening' ), $n( 'post_created' ), $n( 'post_updated' ) );
		/* translators: %d: number */
		$lines[] = sprintf( __( 'Media added: %d', 'doctorx-hardening' ), $n( 'attachment_created' ) );
		/* translators: 1: installed, 2: updated, 3: activated, 4: deactivated */
		$lines[] = sprintf( __( 'Plugins: %1$d installed, %2$d updated, %3$d activated, %4$d deactivated', 'doctorx-hardening' ), $n( 'plugin_installed' ), $n( 'plugin_updated' ) + $n( 'plugin_bulk_updated' ), $n( 'plugin_activated' ), $n( 'plugin_deactivated' ) );
		$lines[] = '';
		$lines[] = __( 'By kind:', 'doctorx-hardening' );
		foreach ( (array) $kinds as $k ) {
			$lines[] = '  ' . DoctorX_Hardening_Activity::logger_name( $k->logger ) . ': ' . (int) $k->n;
		}
		if ( $people ) {
			$lines[] = '';
			$lines[] = __( 'Most active people:', 'doctorx-hardening' );
			foreach ( $people as $p ) {
				$lines[] = '  ' . $p->user_login . ': ' . (int) $p->n;
			}
		}
		if ( ! empty( $s['report_rich'] ) ) {
			$lines = array_merge( $lines, self::report_details( $since ) );
		}
		$lines[] = '';
		$lines[] = __( 'The whole record:', 'doctorx-hardening' ) . ' ' . DoctorX_Hardening_Activity_Admin::url();
		return $lines;
	}

	/**
	 * The detailed part of the weekly email (Simple History Premium's report): who signed in and who failed to (with
	 * names and addresses), what was edited and by whom, plugin changes with versions, WordPress updates, uploads with
	 * their files and uploaders, comments, theme switches. Each list is cut at ten lines.
	 *
	 * @param string $since UTC.
	 * @return string[]
	 */
	public static function report_details( $since ) {
		global $wpdb;
		$table = DoctorX_Hardening_Activity::table();
		$out   = array();
		$block = function ( $title, $rows, $line ) use ( &$out ) {
			if ( ! $rows ) {
				return;
			}
			$out[] = '';
			$out[] = $title;
			foreach ( array_slice( $rows, 0, 10 ) as $r ) {
				$out[] = '  ' . $line( $r );
			}
			if ( count( $rows ) > 10 ) {
				/* translators: %d: number */
				$out[] = '  ' . sprintf( __( '... and %d more', 'doctorx-hardening' ), count( $rows ) - 10 );
			}
		};
		$who = static function ( $r ) {
			return DoctorX_Hardening_Activity::who( $r );
		};
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$block( __( 'Signed in:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND message_key = 'user_logged_in' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) use ( $who ) {
			return $who( $r ) . ' · ' . DoctorX_Hardening_Activity::when( $r->last_at ) . ( '' !== (string) $r->ip ? ' · ' . $r->ip : '' );
		} );
		$block( __( 'Failed sign-ins (names tried, address, times):', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT names, ip, SUM(count) n FROM %i WHERE last_at >= %s AND message_key IN ('user_login_failed','user_unknown_login_failed','user_two_factor_login_failed') GROUP BY names, ip ORDER BY n DESC, names ASC, ip ASC LIMIT 11", $table, $since ) ), static function ( $r ) {
			return ( '' !== (string) $r->names ? str_replace( ',', ', ', (string) $r->names ) : '?' ) . ' · ' . ( '' !== (string) $r->ip ? $r->ip : '?' ) . ' · ' . (int) $r->n;
		} );
		$block( __( 'Posts and pages edited:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND logger = 'SimplePostLogger' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) use ( $who ) {
			return DoctorX_Hardening_Activity::text( $r ) . ' · ' . $who( $r );
		} );
		$block( __( 'Plugins:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND logger = 'SimplePluginLogger' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) use ( $who ) {
			return DoctorX_Hardening_Activity::text( $r ) . ' · ' . $who( $r );
		} );
		$block( __( 'WordPress updates:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND logger = 'SimpleCoreUpdatesLogger' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) {
			return DoctorX_Hardening_Activity::text( $r );
		} );
		$block( __( 'Media uploaded:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND message_key = 'attachment_created' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) use ( $who ) {
			$c = DoctorX_Hardening_Activity::context( $r );
			return ( isset( $c['attachment_filename'] ) ? $c['attachment_filename'] : $r->object_name ) . ' · ' . $who( $r );
		} );
		$block( __( 'Comments:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND logger = 'SimpleCommentsLogger' AND message_key LIKE %s ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since, '%_added' ) ), static function ( $r ) {
			$c = DoctorX_Hardening_Activity::context( $r );
			return ( isset( $c['comment_author'] ) ? $c['comment_author'] : '?' ) . ' · ' . ( isset( $c['comment_post_title'] ) ? $c['comment_post_title'] : '' );
		} );
		$block( __( 'Themes:', 'doctorx-hardening' ), $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE last_at >= %s AND message_key = 'theme_switched' ORDER BY last_at DESC, id DESC LIMIT 11", $table, $since ) ), static function ( $r ) use ( $who ) {
			return DoctorX_Hardening_Activity::text( $r ) . ' · ' . $who( $r );
		} );
		// phpcs:enable
		return $out;
	}


	/* ------------------------------------------------------------------ REST API */

	public static function rest() {
		register_rest_route(
			'doctorx-hardening/v1',
			'/activity',
			array(
				array(
					'methods'             => 'GET',
					'permission_callback' => static function () {
						return current_user_can( DoctorX_Hardening_Activity::view_cap() );
					},
					'callback'            => array( __CLASS__, 'rest_list' ),
				),
				array(
					'methods'             => 'POST',
					'permission_callback' => array( __CLASS__, 'rest_may_change' ),
					'callback'            => array( __CLASS__, 'rest_add' ),
					'args'                => array(
						'message' => array( 'type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field' ),
						'note'    => array( 'type' => 'string', 'sanitize_callback' => 'sanitize_textarea_field' ),
						'level'   => array( 'type' => 'string', 'enum' => array_keys( DoctorX_Hardening_Activity::levels() ), 'default' => 'info', 'sanitize_callback' => 'sanitize_key' ),
						'date'    => array( 'type' => 'string', 'sanitize_callback' => 'sanitize_text_field' ),
					),
				),
			)
		);
	}

	/**
	 * Who may add to the record or pin its events over the REST API: an administrator who may also open the record
	 * (the record's own capability, so the chosen roles and stealth mode decide here too, as on its screen).
	 *
	 * @return bool
	 */
	public static function rest_may_change() {
		return current_user_can( 'manage_options' ) && current_user_can( DoctorX_Hardening_Activity::view_cap() );
	}

	/** Reactions and pins over the REST API (Simple History's /events/<id>/react, /unreact, /stick, /unstick). */
	public static function rest_more() {
		foreach ( array( 'react' => true, 'unreact' => false ) as $route => $add ) {
			register_rest_route(
				'doctorx-hardening/v1',
				'/activity/(?P<id>\d+)/' . $route,
				array(
					'methods'             => 'POST',
					'permission_callback' => static function () {
						return is_user_logged_in() && current_user_can( DoctorX_Hardening_Activity::view_cap() );
					},
					'args'                => array( 'type' => array( 'type' => 'string', 'default' => 'thumbsup', 'sanitize_callback' => 'sanitize_text_field' ) ),
					'callback'            => static function ( WP_REST_Request $req ) use ( $add ) {
						$r = DoctorX_Hardening_Activity::react( (int) $req['id'], (string) $req['type'], $add );
						return is_wp_error( $r ) ? new WP_Error( $r->get_error_code(), $r->get_error_message(), array( 'status' => 403 ) ) : rest_ensure_response( array( 'ok' => (bool) $r ) );
					},
				)
			);
		}
		foreach ( array( 'stick' => true, 'unstick' => false ) as $route => $pin ) {
			register_rest_route(
				'doctorx-hardening/v1',
				'/activity/(?P<id>\d+)/' . $route,
				array(
					'methods'             => 'POST',
					'permission_callback' => array( __CLASS__, 'rest_may_change' ),
					'callback'            => static function ( WP_REST_Request $req ) use ( $pin ) {
						return rest_ensure_response( array( 'ok' => DoctorX_Hardening_Activity::stick( (int) $req['id'], $pin ) ) );
					},
				)
			);
		}
	}

	public static function rest_list( WP_REST_Request $req ) {
		$args = array(
			'per_page' => max( 1, min( 100, (int) ( $req['per_page'] ? $req['per_page'] : 20 ) ) ),
			'page'     => max( 1, (int) ( $req['page'] ? $req['page'] : 1 ) ),
		);
		foreach ( array( 'from', 'to', 'level', 'logger', 'initiator', 'search', 'user' ) as $k ) {
			if ( null !== $req[ $k ] && is_string( $req[ $k ] ) ) {
				$args[ $k ] = sanitize_text_field( $req[ $k ] );
			}
		}
		// 0.5.0: Simple History's other search options (one post, message type, how it came, address and range,
		// and the "leave out" filters), and events after an id.
		foreach ( array( 'object_id', 'message_key', 'via', 'ip', 'subnet', 'exclude_search', 'exclude_level', 'exclude_logger', 'exclude_initiator', 'exclude_message', 'exclude_user', 'after_id' ) as $k ) {
			if ( null !== $req[ $k ] && is_string( $req[ $k ] ) && '' !== $req[ $k ] ) {
				$args[ $k ] = sanitize_text_field( $req[ $k ] );
			}
		}
		$res = DoctorX_Hardening_Activity::query( $args );
		$ips = DoctorX_Hardening_Activity::can_see_ips();
		$out = array();
		foreach ( $res['rows'] as $r ) {
			$out[] = array(
				'id'          => (int) $r->id,
				'date_gmt'    => $r->created_at,
				'last_gmt'    => $r->last_at,
				'logger'      => $r->logger,
				'level'       => $r->level,
				'message_key' => $r->message_key,
				'message'     => DoctorX_Hardening_Activity::text( $r ),
				'initiator'   => $r->initiator,
				'user_id'     => (int) $r->user_id,
				'count'       => (int) $r->count,
				'ip'          => $ips ? $r->ip : null,
				'via'         => $r->via,
				'sticky'      => (bool) $r->sticky,
				'who'         => DoctorX_Hardening_Activity::who( $r ),
				'when'        => DoctorX_Hardening_Activity::when( $r->last_at ),
				'notes'       => DoctorX_Hardening_Activity_Tools::notes( $r ),
				'reactions'   => ( static function ( $c ) {
					$x = isset( $c['_reactions'] ) ? ( is_array( $c['_reactions'] ) ? $c['_reactions'] : json_decode( (string) $c['_reactions'], true ) ) : array();
					return is_array( $x ) ? $x : array();
				} )( DoctorX_Hardening_Activity::context( $r ) ),
			);
		}
		$resp = rest_ensure_response( $out );
		$resp->header( 'X-WP-Total', (string) $res['total'] );
		return $resp;
	}

	public static function rest_add( WP_REST_Request $req ) {
		// 0.5.0: with entries by hand switched on, a date in the past may be given ("date": website's own time).
		if ( ! empty( DoctorX_Hardening_Activity::settings()['entries'] ) && is_string( $req['date'] ) && '' !== $req['date'] ) {
			$id = DoctorX_Hardening_Activity_Tools::entry( (string) $req['message'], (string) $req['level'], (string) $req['note'], sanitize_text_field( (string) $req['date'] ) );
			return is_wp_error( $id ) ? new WP_Error( $id->get_error_code(), $id->get_error_message(), array( 'status' => 400 ) ) : rest_ensure_response( array( 'id' => (int) $id ) );
		}
		$id = DoctorX_Hardening_Activity::log( 'CustomEntryLogger', 'custom_entry_added', (string) $req['level'], array( 'message' => sanitize_text_field( (string) $req['message'] ), 'note' => sanitize_textarea_field( (string) $req['note'] ) ) );
		return rest_ensure_response( array( 'id' => (int) $id ) );
	}

	/* ------------------------------------------------------------------ privacy */

	public static function exporters( $list ) {
		$list['doctorx-hardening-activity'] = array(
			'exporter_friendly_name' => __( 'Activity record', 'doctorx-hardening' ),
			'callback'               => array( __CLASS__, 'export_person' ),
		);
		return $list;
	}

	public static function erasers( $list ) {
		$list['doctorx-hardening-activity'] = array(
			'eraser_friendly_name' => __( 'Activity record', 'doctorx-hardening' ),
			'callback'             => array( __CLASS__, 'erase_person' ),
		);
		return $list;
	}

	/**
	 * The events about a person: done by their account, about their account (a wrong password typed for it), or
	 * naming their login or email (a failed sign-in with their name, a reset link asked for them).
	 *
	 * @param WP_User $u     The person.
	 * @param int     $limit How many.
	 * @param int     $offset From where.
	 * @param bool    $not_erased Leave out what was erased already.
	 * @return object[]
	 */
	private static function person_rows( WP_User $u, $limit, $offset = 0, $not_erased = false ) {
		global $wpdb;
		// 0.5.0 (review 1): also the notes the person wrote ("user_id":<id> inside _notes) and any event whose details or
		// message name the person's email in free text (a note, an entry added by hand), as a whole address only.
		// The login is looked for only as the value of a detail that holds a login (login, user_login, created_user_login,
		// failed_username, ...): a login such as "editor" must not match every event whose _user_role is "editor".
		$login = $wpdb->esc_like( trim( (string) wp_json_encode( (string) $u->user_login, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ), '"' ) );
		$mail  = self::email_regexp( (string) $u->user_email );
		// With $not_erased, events erased already (whole, or this person's part) are left out.
		return (array) $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				"SELECT * FROM %i WHERE ( user_id = %d OR ( object_type = 'user' AND object_id = %d ) OR FIND_IN_SET( %s, names ) > 0 OR FIND_IN_SET( %s, names ) > 0 OR context LIKE %s OR context LIKE %s OR context LIKE %s OR context LIKE %s OR context LIKE %s OR context REGEXP %s OR message REGEXP %s )"
				. ' AND ( %d = 0 OR ( context NOT LIKE %s AND context NOT LIKE %s ) ) ORDER BY id LIMIT %d OFFSET %d',
				DoctorX_Hardening_Activity::table(),
				(int) $u->ID,
				(int) $u->ID,
				str_replace( ',', ' ', $u->user_login ),
				str_replace( ',', ' ', $u->user_email ),
				'%"' . $wpdb->esc_like( $u->user_email ) . '"%',
				'%login":"' . $login . '"%',
				'%username":"' . $login . '"%',
				'%"user_id":' . (int) $u->ID . ',%',
				'%"user_id":' . (int) $u->ID . '}%',
				$mail,
				$mail,
				$not_erased ? 1 : 0,
				'%"_erased":1%',
				'%"e' . substr( wp_hash( strtolower( (string) $u->user_email ), 'auth' ), 0, 16 ) . '"%',
				(int) $limit,
				(int) $offset
			)
		);
	}

	/** @return string A MySQL / MariaDB regular expression that finds an email address as a whole address. */
	private static function email_regexp( $email ) {
		$out = '';
		foreach ( str_split( strtolower( (string) $email ) ) as $c ) {
			$out .= ctype_alnum( $c ) ? $c : ( '^' === $c ? '\\^' : '[' . $c . ']' );
		}
		return '(^|[^A-Za-z0-9._%+-])' . ( '' !== $out ? $out : 'x^' ) . '($|[^A-Za-z0-9.-])';
	}

	/** @return string Text with a person's email address taken out. */
	private static function without_email( $text, $email ) {
		return (string) preg_replace( '/(?<![A-Za-z0-9._%+-])' . preg_quote( (string) $email, '/' ) . '(?![A-Za-z0-9-]|\.[A-Za-z0-9])/i', '[removed]', (string) $text );
	}

	/**
	 * The notes on an event that the person wrote or that name them, and an entry's own words that name them.
	 *
	 * @param object  $r Event.
	 * @param WP_User $u Person.
	 * @return string[]
	 */
	private static function person_words( $r, WP_User $u ) {
		$out = array();
		$ctx = json_decode( (string) $r->context, true );
		$ctx = is_array( $ctx ) ? $ctx : array();
		foreach ( isset( $ctx['_notes'] ) && is_array( $ctx['_notes'] ) ? $ctx['_notes'] : array() as $n ) {
			if ( is_array( $n ) && isset( $n['text'] ) && ( (int) ( isset( $n['user_id'] ) ? $n['user_id'] : 0 ) === (int) $u->ID || self::without_email( $n['text'], $u->user_email ) !== (string) $n['text'] ) ) {
				$out[] = (string) $n['text'];
			}
		}
		if ( 'CustomEntryLogger' === $r->logger && ! empty( $ctx['note'] ) && is_string( $ctx['note'] ) ) {
			$out[] = $ctx['note'];
		}
		return $out;
	}

	/** The events about a person, 200 at a time. */
	public static function export_person( $email, $page = 1 ) {
		$u = get_user_by( 'email', (string) $email );
		if ( ! $u ) {
			return array( 'data' => array(), 'done' => true );
		}
		$rows = self::person_rows( $u, 200, ( max( 1, (int) $page ) - 1 ) * 200 );
		$data = array();
		foreach ( $rows as $r ) {
			$data[] = array(
				'group_id'    => 'drxh-activity',
				'group_label' => __( 'Activity record', 'doctorx-hardening' ),
				'item_id'     => 'drx-activity-' . (int) $r->id,
				'data'        => array(
					array( 'name' => __( 'Time', 'doctorx-hardening' ), 'value' => DoctorX_Hardening_Activity::when( $r->last_at ) ),
					array( 'name' => __( 'What', 'doctorx-hardening' ), 'value' => DoctorX_Hardening_Activity::text( $r ) ),
					array( 'name' => __( 'Address (IP)', 'doctorx-hardening' ), 'value' => trim( (string) $r->ip . ( '' !== (string) $r->xff ? ' (' . $r->xff . ')' : '' ) ) ),
					array( 'name' => __( 'Browser', 'doctorx-hardening' ), 'value' => (string) $r->ua ),
				),
			);
			$words = self::person_words( $r, $u );
			if ( $words ) {
				$data[ count( $data ) - 1 ]['data'][] = array( 'name' => __( 'Notes', 'doctorx-hardening' ), 'value' => implode( "\n", $words ) );
			}
		}
		return array( 'data' => $data, 'done' => count( $rows ) < 200 );
	}

	/** Detail names that say who somebody is, how to reach them, or where they were. */
	const PERSONAL_KEY = '/(^_user_|_email$|^_server_|user_agent|_ip$|_IP$|^_cli_ssh|^_cli_process_user|^_cli_sudo_user|^user_login$|^user_id$|^login$|^login_id$|^failed_username$|_user_login$|_user_id$|_user_first_name$|_user_last_name$|_user_url$|^user_display_name$|^comment_author)/';

	/** Take the person out of the events about them: what happened stays, who it was and where from go. 500 at a time. */
	public static function erase_person( $email, $page = 1 ) {
		global $wpdb;
		$u = get_user_by( 'email', (string) $email );
		if ( ! $u ) {
			return array( 'items_removed' => false, 'items_retained' => false, 'messages' => array(), 'done' => true );
		}
		$table = esc_sql( DoctorX_Hardening_Activity::table() ); // This plugin's own table name (the site's prefix and a fixed name).
		$rows  = self::person_rows( $u, 500, 0, true );
		$mark  = 'e' . substr( wp_hash( strtolower( (string) $u->user_email ), 'auth' ), 0, 16 ); // Says "done for this person" without naming them.
		foreach ( $rows as $r ) {
			$ctx = json_decode( (string) $r->context, true );
			$ctx = is_array( $ctx ) ? $ctx : array();
			// Is the event about the person (theirs, about their account, naming them), or does it only hold a note they
			// wrote or their address in someone's words (review 1)? Then only that goes: another person's event keeps
			// its own details.
			$about = (int) $r->user_id === (int) $u->ID || ( 'user' === $r->object_type && (int) $r->object_id === (int) $u->ID )
				|| in_array( $u->user_login, explode( ',', (string) $r->names ), true ) || in_array( $u->user_email, explode( ',', (string) $r->names ), true )
				|| false !== strpos( (string) $r->context, '"' . $u->user_email . '"' );
			foreach ( $ctx as $k => $v ) {
				if ( is_scalar( $v ) && ( ( preg_match( '/(^|_)login$|username$/', (string) $k ) && (string) $v === (string) $u->user_login ) || ( preg_match( '/(^|_)user_id$|^login_id$/', (string) $k ) && (int) $v === (int) $u->ID ) ) ) {
					$about = true;
				}
			}
			if ( $about ) {
				foreach ( array_keys( $ctx ) as $k ) {
					if ( preg_match( self::PERSONAL_KEY, (string) $k ) ) {
						unset( $ctx[ $k ] );
					}
				}
			}
			// Notes: the person's own lose their writer; their email address goes from every note's words, and from the
			// words of an entry added by hand.
			if ( isset( $ctx['_notes'] ) && is_array( $ctx['_notes'] ) ) {
				foreach ( $ctx['_notes'] as $i => $n ) {
					if ( ! is_array( $n ) ) {
						continue;
					}
					if ( isset( $n['user_id'] ) && (int) $n['user_id'] === (int) $u->ID ) {
						$ctx['_notes'][ $i ]['user_id'] = 0;
					}
					if ( isset( $n['text'] ) ) {
						$ctx['_notes'][ $i ]['text'] = self::without_email( $n['text'], $u->user_email );
					}
				}
			}
			foreach ( array( 'message', 'note', '_annotation' ) as $k ) {
				if ( isset( $ctx[ $k ] ) && is_string( $ctx[ $k ] ) ) {
					$ctx[ $k ] = self::without_email( $ctx[ $k ], $u->user_email );
				}
			}
			if ( $about ) {
				$ctx['_erased'] = 1;
				$set            = array( 'user_id' => 0, 'user_login' => '', 'ip' => '', 'xff' => '', 'ua' => '', 'names' => '', 'context' => wp_json_encode( $ctx ), 'message' => self::without_email( (string) $r->message, $u->user_email ) );
				if ( 'user' === $r->object_type ) {
					$set['object_id']   = 0;
					$set['object_name'] = '';
				}
			} else {
				$ctx['_erased_for']   = array_values( array_unique( array_merge( isset( $ctx['_erased_for'] ) ? (array) $ctx['_erased_for'] : array(), array( $mark ) ) ) );
				$set                  = array( 'context' => wp_json_encode( $ctx ), 'message' => self::without_email( (string) $r->message, $u->user_email ) );
			}
			$wpdb->update( $table, $set, array( 'id' => (int) $r->id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		return array( 'items_removed' => count( $rows ) > 0, 'items_retained' => false, 'messages' => array(), 'done' => count( $rows ) < 500 );
	}

	public static function privacy_text() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$full = 'full' === DoctorX_Hardening_Activity::settings()['ip'];
		$text = '<p>' . esc_html__( 'This website keeps a record of changes made on it and of sign-ins, for its security. When you sign in, try to sign in, or change something on the website, the record keeps what was done, when, your username, the address (IP) your request came from and your browser\'s name.', 'doctorx-hardening' ) . ' '
			. ( $full ? esc_html__( 'The address is kept whole.', 'doctorx-hardening' ) : esc_html__( 'The address is kept without its last part.', 'doctorx-hardening' ) ) . ' '
			/* translators: %d: days */
			. esc_html( sprintf( __( 'Events are removed after %d days.', 'doctorx-hardening' ), (int) DoctorX_Hardening_Activity::settings()['keep_days'] ) ) . '</p>';
		$s = DoctorX_Hardening_Activity::settings();
		if ( ! empty( $s['forward'] ) && DoctorX_Hardening_Activity_Forward::active() ) {
			$names = array();
			foreach ( DoctorX_Hardening_Activity_Forward::active() as $d ) {
				$names[] = DoctorX_Hardening_Activity_Forward::types()[ $d['type'] ];
			}
			/* translators: %s: list of services */
			$text .= '<p>' . esc_html( sprintf( __( 'Each record, with the username and the address, is also sent to: %s.', 'doctorx-hardening' ), implode( ', ', array_unique( $names ) ) ) ) . '</p>';
		}
		if ( 'ipinfo' === $s['geo'] ) {
			$text .= '<p>' . esc_html__( 'When an administrator looks into an address, it is sent to ipinfo.io to find where it is.', 'doctorx-hardening' ) . '</p>';
		}
		wp_add_privacy_policy_content( __( 'DoctorX Hardening activity record', 'doctorx-hardening' ), $text );
	}
}

/**
 * WP-CLI: wp drx-activity list|export|import|purge|report.
 */
class DoctorX_Hardening_Activity_CLI {

	/**
	 * List the latest events.
	 *
	 * ## OPTIONS
	 *
	 * [--count=<n>]
	 * : How many. Default 20.
	 *
	 * [--search=<text>]
	 * : Only events with this text.
	 *
	 * [--logger=<slug>]
	 * : Only this kind (SimpleUserLogger, ...).
	 *
	 * [--format=<format>]
	 * : table, csv, json, yaml. Default table.
	 *
	 * @subcommand list
	 *
	 * @param array $args  Positional.
	 * @param array $assoc Named.
	 */
	public function list_( $args, $assoc ) {
		$res  = DoctorX_Hardening_Activity::query(
			array(
				'per_page' => isset( $assoc['count'] ) ? (int) $assoc['count'] : 20,
				'search'   => isset( $assoc['search'] ) ? (string) $assoc['search'] : '',
				'logger'   => isset( $assoc['logger'] ) ? (string) $assoc['logger'] : '',
				'loggers'  => true,
			)
		);
		$rows = array();
		foreach ( $res['rows'] as $r ) {
			$rows[] = array(
				'id'        => (int) $r->id,
				'date'      => DoctorX_Hardening_Activity::when( $r->last_at, 'Y-m-d H:i:s' ),
				'initiator' => $r->initiator,
				'who'       => DoctorX_Hardening_Activity::who( $r ),
				'message'   => DoctorX_Hardening_Activity::text( $r ),
				'count'     => (int) $r->count,
				'ip'        => $r->ip,
				'via'       => $r->via,
			);
		}
		WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'id', 'date', 'initiator', 'who', 'message', 'count', 'ip', 'via' ) );
	}

	/**
	 * Bring in Simple History's events (once; running it again brings in only new ones).
	 */
	public function import( $args, $assoc ) {
		$done = DoctorX_Hardening_Activity_Import::run();
		WP_CLI::success( sprintf( 'Imported %d events, %d were already here.', $done['imported'], $done['skipped'] ) );
	}

	/**
	 * Remove events older than the kept days now.
	 */
	public function purge( $args, $assoc ) {
		WP_CLI::success( sprintf( 'Removed %d events.', DoctorX_Hardening_Activity::purge() ) );
	}

	/**
	 * Send the weekly email now.
	 */
	public function report( $args, $assoc ) {
		DoctorX_Hardening_Activity_Extras::maybe_report( true ) ? WP_CLI::success( 'Sent.' ) : WP_CLI::warning( 'Not sent.' );
	}

	/* 0.5.0: the rest of Simple History's commands (get, search, add, sticky, stealth-mode, core-files, db, info) and
	   the Premium ones (alerts, forwarding), plus export, backfill, notes and stats. */

	/** The filters the commands below understand (Simple History's names where it has them). */
	private function filters( array $assoc ) {
		$f = array( 'loggers' => true, 'ips' => true );
		$map = array( 'search' => 'search', 'logger' => 'logger', 'level' => 'level', 'initiator' => 'initiator', 'user' => 'user', 'from' => 'from', 'to' => 'to', 'ip' => 'ip', 'subnet' => 'subnet', 'message' => 'message_key', 'object-id' => 'object_id', 'via' => 'via', 'exclude-search' => 'exclude_search', 'exclude-logger' => 'exclude_logger', 'exclude-level' => 'exclude_level', 'exclude-initiator' => 'exclude_initiator', 'exclude-message' => 'exclude_message', 'exclude-user' => 'exclude_user' );
		foreach ( $map as $opt => $key ) {
			if ( isset( $assoc[ $opt ] ) && '' !== (string) $assoc[ $opt ] ) {
				$f[ $key ] = (string) $assoc[ $opt ];
			}
		}
		return $f;
	}

	/** Table lines for events. */
	private function show( array $rows, array $assoc ) {
		$out = array();
		foreach ( $rows as $r ) {
			$out[] = array(
				'id'        => (int) $r->id,
				'date'      => DoctorX_Hardening_Activity::when( $r->last_at, 'Y-m-d H:i:s' ),
				'initiator' => $r->initiator,
				'who'       => DoctorX_Hardening_Activity::who( $r ),
				'message'   => DoctorX_Hardening_Activity::text( $r ),
				'count'     => (int) $r->count,
				'ip'        => $r->ip,
				'via'       => $r->via,
				'logger'    => $r->logger,
				'level'     => $r->level,
				'sticky'    => (int) $r->sticky,
			);
		}
		WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $out, isset( $assoc['fields'] ) ? explode( ',', (string) $assoc['fields'] ) : array( 'id', 'date', 'initiator', 'who', 'message', 'count', 'ip', 'via' ) );
	}

	/**
	 * Search events, with every filter of the record's screen.
	 *
	 * ## OPTIONS
	 *
	 * [<words>...]
	 * : Words to find.
	 *
	 * [--count=<n>]
	 * : How many. Default 20.
	 *
	 * [--logger=<slug>]
	 * : Only this kind (SimpleUserLogger, ...).
	 *
	 * [--level=<level>]
	 * : Only this level.
	 *
	 * [--initiator=<who>]
	 * : Only events done by: wp_user, web_user, wp, wp_cli, other.
	 *
	 * [--user=<user>]
	 * : Only this person (id or login).
	 *
	 * [--from=<date>]
	 * : From this day (Y-m-d, the website's own days).
	 *
	 * [--to=<date>]
	 * : Up to this day (Y-m-d).
	 *
	 * [--ip=<address>]
	 * : Only this address.
	 *
	 * [--subnet=<cidr>]
	 * : Only this address range (203.0.113.0/24).
	 *
	 * [--message=<key>]
	 * : Only this message key.
	 *
	 * [--object-id=<id>]
	 * : Only events about this post or object.
	 *
	 * [--exclude-search=<words>]
	 * : Leave out events with these words.
	 *
	 * [--exclude-logger=<slugs>]
	 * : Leave out these kinds (comma separated).
	 *
	 * [--exclude-level=<levels>]
	 * : Leave out these levels.
	 *
	 * [--exclude-initiator=<initiators>]
	 * : Leave out these initiators.
	 *
	 * [--exclude-message=<list>]
	 * : Leave out these events (Logger:key, comma separated).
	 *
	 * [--exclude-user=<ids>]
	 * : Leave out these people (ids, comma separated).
	 *
	 * [--format=<format>]
	 * : table, csv, json, yaml.
	 *
	 * [--fields=<fields>]
	 * : Columns to show (comma separated).
	 */
	public function search( $args, $assoc ) {
		$f             = $this->filters( $assoc );
		$f['per_page'] = isset( $assoc['count'] ) ? (int) $assoc['count'] : 20;
		if ( $args ) {
			$f['search'] = implode( ' ', $args );
		}
		$res = DoctorX_Hardening_Activity::query( $f );
		$this->show( $res['rows'], $assoc );
	}

	/**
	 * Every detail of one event.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : A value.
	 */
	public function get( $args, $assoc ) {
		$res = DoctorX_Hardening_Activity::query( array( 'id' => (int) $args[0], 'loggers' => true, 'ips' => true, 'per_page' => 1 ) );
		if ( ! $res['rows'] ) {
			WP_CLI::error( 'There is no such event.' );
		}
		$one = DoctorX_Hardening_Activity_Tools::plain_rows( $res['rows'] );
		WP_CLI::line( (string) wp_json_encode( $one[0], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) );
	}

	/**
	 * Add an entry by hand.
	 *
	 * ## OPTIONS
	 *
	 * <message>
	 * : A value.
	 *
	 * [--note=<text>]
	 * : More words.
	 *
	 * [--level=<level>]
	 * : Only this level.
	 *
	 * [--date=<date>]
	 * : Y-m-d H:i in the website's own time; needs "Entries by hand" switched on.
	 */
	public function add( $args, $assoc ) {
		$level = isset( $assoc['level'] ) ? (string) $assoc['level'] : 'info';
		$note  = isset( $assoc['note'] ) ? (string) $assoc['note'] : '';
		if ( ! empty( $assoc['date'] ) && empty( DoctorX_Hardening_Activity::settings()['entries'] ) ) {
			WP_CLI::error( 'A date needs "Entries by hand" switched on (More settings).' );
		}
		$id = DoctorX_Hardening_Activity_Tools::entry( (string) $args[0], $level, $note, isset( $assoc['date'] ) ? (string) $assoc['date'] : '' );
		if ( is_wp_error( $id ) ) {
			WP_CLI::error( $id->get_error_message() );
		}
		$id ? WP_CLI::success( 'Added event ' . (int) $id . '.' ) : WP_CLI::warning( 'Nothing was added (the record is off, or this kind is not recorded).' );
	}

	/**
	 * Download events as csv, json, jsonl or html (to the screen, or a file with > file).
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : csv, json, jsonl, html. Default csv.
	 *
	 * [--[no-]header]
	 * : CSV with its header row (default yes).
	 *
	 * [--search=<words>]
	 * : Only events with these words.
	 *
	 * [--logger=<slug>]
	 * : Only this kind (SimpleUserLogger, ...).
	 *
	 * [--from=<date>]
	 * : From this day (Y-m-d, the website's own days).
	 *
	 * [--to=<date>]
	 * : Up to this day (Y-m-d).
	 */
	public function export( $args, $assoc ) {
		$f = $this->filters( $assoc );
		if ( isset( $assoc['header'] ) && ! $assoc['header'] ) {
			$f['no_header'] = 1;
		}
		$fh = fopen( 'php://stdout', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		DoctorX_Hardening_Activity_Admin::export_body( $f, isset( $assoc['format'] ) ? (string) $assoc['format'] : 'csv', $fh );
	}

	/**
	 * Events pinned to the top: list, pin, unpin.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : list, stick or unstick.
	 *
	 * [<id>]
	 * : The event.
	 *
	 * [--format=<format>]
	 * : For list: table, csv, json, yaml.
	 */
	public function sticky( $args, $assoc ) {
		global $wpdb;
		$action = $args[0];
		if ( 'list' === $action ) {
			$res = DoctorX_Hardening_Activity::query( array( 'sticky' => 1, 'per_page' => 100, 'loggers' => true, 'ips' => true ) );
			$this->show( $res['rows'], $assoc );
			return;
		}
		if ( empty( $args[1] ) || ! in_array( $action, array( 'stick', 'unstick' ), true ) ) {
			WP_CLI::error( 'Say list, or stick / unstick and an event id.' );
		}
		$n = $wpdb->update( DoctorX_Hardening_Activity::table(), array( 'sticky' => 'stick' === $action ? 1 : 0 ), array( 'id' => (int) $args[1] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		false === $n ? WP_CLI::error( 'Not changed.' ) : WP_CLI::success( 'stick' === $action ? 'Pinned.' : 'Unpinned.' );
	}

	/**
	 * Stealth mode: only the people named may see the record.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : status, enable, disable, get-authorized-emails, set-authorized-emails.
	 *
	 * [<emails>]
	 * : For set-authorized-emails (and enable): "a@b.ca,*@team.ca".
	 *
	 * @subcommand stealth-mode
	 */
	public function stealth_mode( $args, $assoc ) {
		$s = DoctorX_Hardening_Activity::settings();
		switch ( $args[0] ) {
			case 'status':
				WP_CLI::line( '' !== trim( (string) $s['stealth'] ) ? 'Stealth mode is on.' : 'Stealth mode is off.' );
				return;
			case 'get-authorized-emails':
				WP_CLI::line( (string) $s['stealth'] );
				return;
			case 'disable':
				$s['stealth'] = '';
				break;
			case 'enable':
			case 'set-authorized-emails':
				$list = isset( $args[1] ) ? (string) $args[1] : ( '' !== (string) $s['stealth'] ? (string) $s['stealth'] : '' );
				if ( '' === trim( $list ) ) {
					WP_CLI::error( 'Name the people: wp drx-activity stealth-mode enable "you@example.com,*@team.example"' );
				}
				$s['stealth'] = DoctorX_Hardening_Activity_More::clean_stealth( $list );
				break;
			default:
				WP_CLI::error( 'Unknown action.' );
		}
		DoctorX_Hardening_Activity_More::save_settings( $s );
		WP_CLI::success( '' !== $s['stealth'] ? 'Stealth mode is on for: ' . $s['stealth'] : 'Stealth mode is off.' );
	}

	/**
	 * Check WordPress's own files against WordPress.org's checksums now.
	 *
	 * @subcommand core-files
	 */
	public function core_files( $args, $assoc ) {
		if ( 'failed' === DoctorX_Hardening_Activity_Core_Files::run() ) {
			WP_CLI::warning( 'The check could not be done: WordPress.org\'s checksums could not be fetched.' );
			return;
		}
		$st = get_option( DoctorX_Hardening_Activity_Core_Files::STATE );
		WP_CLI::success( sprintf( 'Checked %d files; %d changed or missing.', isset( $st['checked'] ) ? (int) $st['checked'] : 0, isset( $st['files'] ) ? count( (array) $st['files'] ) : 0 ) );
	}

	/**
	 * The table: rows, size, oldest and newest event.
	 */
	public function db( $args, $assoc ) {
		global $wpdb;
		$t   = DoctorX_Hardening_Activity::table();
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT COUNT(*) n, COALESCE(SUM(count),0) events, MIN(created_at) oldest, MAX(last_at) newest FROM %i', $t ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$sz  = $wpdb->get_row( $wpdb->prepare( 'SELECT data_length + index_length bytes FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = %s', $t ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		WP_CLI\Utils\format_items( 'table', array( array( 'table' => $t, 'rows' => (int) $row->n, 'events' => (int) $row->events, 'oldest_utc' => (string) $row->oldest, 'newest_utc' => (string) $row->newest, 'size_kb' => $sz ? round( $sz->bytes / 1024 ) : 0 ) ), array( 'table', 'rows', 'events', 'oldest_utc', 'newest_utc', 'size_kb' ) );
	}

	/**
	 * What is switched on.
	 */
	public function info( $args, $assoc ) {
		$s   = DoctorX_Hardening_Activity::settings();
		$out = array();
		foreach ( $s as $k => $v ) {
			if ( in_array( $k, array( 'rss_secret' ), true ) ) {
				$v = '' !== (string) $v ? '(kept)' : '';
			} elseif ( is_array( $v ) ) {
				$v = in_array( $k, array( 'alert_dest', 'alert_rules', 'forward_dest' ), true ) ? count( $v ) . ' set up' : implode( ',', array_map( 'strval', array_keys( $v ) === range( 0, count( $v ) - 1 ) ? $v : array_keys( $v ) ) );
			}
			$out[] = array( 'setting' => $k, 'value' => (string) $v );
		}
		WP_CLI\Utils\format_items( 'table', $out, array( 'setting', 'value' ) );
	}

	/**
	 * Make events from existing posts, pages, media and users.
	 *
	 * ## OPTIONS
	 *
	 * [--types=<types>]
	 * : Post types, comma separated (default: every public one, media included).
	 *
	 * [--[no-]users]
	 * : Users too (default yes).
	 *
	 * [--from=<date>]
	 * : From this day (Y-m-d, the website's own days).
	 *
	 * [--to=<date>]
	 * : Up to this day (Y-m-d).
	 *
	 * [--limit=<n>]
	 * : At most this many of each type (default: no limit).
	 *
	 * [--remove]
	 * : Remove what backfill made instead (asks first; --yes to skip the question).
	 *
	 * [--yes]
	 * : With --remove: do not ask.
	 */
	public function backfill( $args, $assoc ) {
		if ( ! empty( $assoc['remove'] ) ) {
			WP_CLI::confirm( 'Remove every event backfill made?', $assoc );
			WP_CLI::success( sprintf( 'Removed %d backfilled events.', DoctorX_Hardening_Activity_Tools::backfill_remove() ) );
			return;
		}
		$a = array( 'users' => ! isset( $assoc['users'] ) || $assoc['users'] );
		foreach ( array( 'from', 'to', 'limit' ) as $k ) {
			if ( isset( $assoc[ $k ] ) ) {
				$a[ $k ] = $assoc[ $k ];
			}
		}
		if ( ! empty( $assoc['types'] ) ) {
			$a['types'] = explode( ',', (string) $assoc['types'] );
		}
		$done = DoctorX_Hardening_Activity_Tools::backfill( $a );
		WP_CLI::success( sprintf( 'Made %d post and media events and %d user events.', $done['posts'], $done['users'] ) );
	}

	/**
	 * Notes on an event: list, add, remove.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : list, add or remove.
	 *
	 * <id>
	 * : The event.
	 *
	 * [<text>]
	 * : The note (add) or the note's id (remove).
	 *
	 * [--format=<format>]
	 * : For list: table, csv, json, yaml.
	 */
	public function notes( $args, $assoc ) {
		$id = (int) $args[1];
		if ( 'list' !== $args[0] && ! get_current_user_id() ) {
			WP_CLI::error( 'A note has a writer: run it as a person, with --user=<login>.' );
		}
		if ( 'list' === $args[0] ) {
			$res = DoctorX_Hardening_Activity::query( array( 'id' => $id, 'loggers' => true, 'per_page' => 1 ) );
			$out = array();
			foreach ( $res['rows'] ? DoctorX_Hardening_Activity_Tools::notes( $res['rows'][0] ) : array() as $n ) {
				$out[] = array( 'id' => $n['id'], 'user_id' => $n['user_id'], 'at' => $n['at'], 'text' => $n['text'] );
			}
			WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $out, array( 'id', 'user_id', 'at', 'text' ) );
			return;
		}
		$r = 'add' === $args[0] ? DoctorX_Hardening_Activity_Tools::note( $id, isset( $args[2] ) ? (string) $args[2] : '' ) : DoctorX_Hardening_Activity_Tools::note( $id, '', isset( $args[2] ) ? (string) $args[2] : '' );
		is_wp_error( $r ) ? WP_CLI::error( $r->get_error_message() ) : WP_CLI::success( 'Done.' );
	}

	/**
	 * The numbers of History insights.
	 *
	 * ## OPTIONS
	 *
	 * [--range=<range>]
	 * : today, 7, 30, 90, 180, 365, all. Default 30.
	 */
	public function stats( $args, $assoc ) {
		WP_CLI::line( (string) wp_json_encode( DoctorX_Hardening_Activity_Tools::stats( isset( $assoc['range'] ) ? (string) $assoc['range'] : '30' ), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE ) );
	}

	/**
	 * Alerts: list destinations and rules, presets, or send a test to a destination.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : list, presets, test, on, off.
	 *
	 * [<id>]
	 * : Destination id (test).
	 */
	public function alerts( $args, $assoc ) {
		$s = DoctorX_Hardening_Activity::settings();
		switch ( $args[0] ) {
			case 'list':
				$st  = DoctorX_Hardening_Activity_Alerts::status();
				$out = array();
				foreach ( (array) $s['alert_dest'] as $id => $d ) {
					$out[] = array( 'kind' => 'destination', 'id' => $id, 'name' => isset( $d['name'] ) ? $d['name'] : '', 'type' => isset( $d['type'] ) ? $d['type'] : '', 'on' => '', 'last_ok' => isset( $st[ $id ]['ok_at'] ) ? wp_date( 'Y-m-d H:i', (int) $st[ $id ]['ok_at'] ) : '', 'last_error' => isset( $st[ $id ]['error'] ) ? $st[ $id ]['error'] : '' );
				}
				foreach ( (array) $s['alert_rules'] as $id => $r ) {
					$out[] = array( 'kind' => 'rule', 'id' => $id, 'name' => isset( $r['name'] ) ? $r['name'] : '', 'type' => ! empty( $r['preset'] ) ? 'preset:' . $r['preset'] : 'custom', 'on' => ! empty( $r['on'] ) ? 'yes' : 'no', 'last_ok' => '', 'last_error' => '' );
				}
				WP_CLI::line( 'Alerts are ' . ( ! empty( $s['alerts'] ) ? 'on' : 'off' ) . '.' );
				WP_CLI\Utils\format_items( 'table', $out, array( 'kind', 'id', 'name', 'type', 'on', 'last_ok', 'last_error' ) );
				return;
			case 'presets':
				$out = array();
				foreach ( DoctorX_Hardening_Activity_Alerts::presets() as $k => $p ) {
					$out[] = array( 'preset' => $k, 'what' => $p[0] );
				}
				WP_CLI\Utils\format_items( 'table', $out, array( 'preset', 'what' ) );
				return;
			case 'test':
				$r = DoctorX_Hardening_Activity_Alerts::test( isset( $args[1] ) ? (string) $args[1] : '' );
				true === $r ? WP_CLI::success( 'Sent.' ) : WP_CLI::error( (string) $r );
				return;
			case 'on':
			case 'off':
				$s['alerts'] = 'on' === $args[0] ? 1 : 0;
				DoctorX_Hardening_Activity_More::save_settings( $s );
				WP_CLI::success( 'Alerts are ' . $args[0] . '.' );
				return;
		}
		WP_CLI::error( 'Unknown action.' );
	}

	/**
	 * Log forwarding: list destinations, or send a test.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : list, test, retry (send what waits now), on, off.
	 *
	 * [<id>]
	 * : A value.
	 */
	public function forward( $args, $assoc ) {
		$s = DoctorX_Hardening_Activity::settings();
		switch ( $args[0] ) {
			case 'list':
				$st  = DoctorX_Hardening_Activity_Forward::status();
				$out = array();
				foreach ( (array) $s['forward_dest'] as $id => $d ) {
					$out[] = array( 'id' => $id, 'name' => isset( $d['name'] ) ? $d['name'] : '', 'type' => isset( $d['type'] ) ? $d['type'] : '', 'on' => ! empty( $d['on'] ) ? 'yes' : 'no', 'sent' => isset( $st[ $id ]['sent'] ) ? (int) $st[ $id ]['sent'] : 0, 'waiting' => DoctorX_Hardening_Activity_Forward::waiting( (string) $id ), 'dropped' => isset( $st[ $id ]['dropped'] ) ? (int) $st[ $id ]['dropped'] : 0, 'last_ok' => isset( $st[ $id ]['ok_at'] ) ? wp_date( 'Y-m-d H:i', (int) $st[ $id ]['ok_at'] ) : '', 'last_error' => isset( $st[ $id ]['error'] ) ? $st[ $id ]['error'] : '' );
				}
				WP_CLI::line( 'Forwarding is ' . ( ! empty( $s['forward'] ) ? 'on' : 'off' ) . '.' );
				WP_CLI\Utils\format_items( 'table', $out, array( 'id', 'name', 'type', 'on', 'sent', 'waiting', 'dropped', 'last_ok', 'last_error' ) );
				return;
			case 'test':
				$r = DoctorX_Hardening_Activity_Forward::test( isset( $args[1] ) ? (string) $args[1] : '' );
				true === $r ? WP_CLI::success( 'Sent.' ) : WP_CLI::error( (string) $r );
				return;
			case 'retry':
				DoctorX_Hardening_Activity_Forward::retry();
				WP_CLI::success( 'Sent what waited, as far as the destinations took it.' );
				return;
			case 'on':
			case 'off':
				$s['forward'] = 'on' === $args[0] ? 1 : 0;
				DoctorX_Hardening_Activity_More::save_settings( $s );
				WP_CLI::success( 'Forwarding is ' . $args[0] . '.' );
				return;
		}
		WP_CLI::error( 'Unknown action.' );
	}
}
