<?php
/**
 * Alerts (Simple History Premium's "Alerts"): when an event matches a rule, a message goes to the rule's
 * destinations: email, Slack, Discord, Telegram, Microsoft Teams or any webhook.
 *
 * Rules are presets (Simple History's: security, content, updates, failed sign-ins, plugin installs, a person made
 * administrator) or custom (kinds, single events, lowest level, who did it, the person's role, a post, words), or
 * made from the record's own filters ("Alert me about events like these"). Destinations are kept once and used by
 * any number of rules.
 *
 * Nothing is sent unless alerts are switched on, the rule is switched on and the destination is complete. Secrets
 * (webhook addresses, the Telegram bot token, signing secrets) are sealed in the vault. Messages are sent once the
 * request has answered. Limits keep a flood quiet: each rule sends at most "max_hour" alerts an hour (the next one
 * says how many were held back), and a failed sign-in counted on an earlier event alerts again only at the 10th,
 * 100th, 1,000th... attempt.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Alerts {

	const STATE = 'doctorx_hardening_activity_alert_state';
	/** A rule's count in the current hour: option name prefix + rule id ("YmdH:n"). */
	const COUNT = 'doctorx_hardening_activity_alert_n_';

	/** @var array[] Alerts waiting for the end of the request: [ rule id, row ]. */
	private static $queue = array();

	/** @return int Events (or alerts) waiting to be sent in this request. */
	public static function pending() {
		return count( self::$queue );
	}

	/** @var bool */
	private static $hooked = false;

	/** @return array<string,string> */
	public static function types() {
		return array(
			'email'    => __( 'Email', 'doctorx-hardening' ),
			'slack'    => __( 'Slack', 'doctorx-hardening' ),
			'discord'  => __( 'Discord', 'doctorx-hardening' ),
			'telegram' => __( 'Telegram', 'doctorx-hardening' ),
			'teams'    => __( 'Microsoft Teams', 'doctorx-hardening' ),
			'webhook'  => __( 'Webhook (JSON)', 'doctorx-hardening' ),
		);
	}

	/** @return string[] Secrets each kind keeps in the vault. */
	public static function secret_fields( $type ) {
		$map = array(
			'slack'    => array( 'url' ),
			'discord'  => array( 'url' ),
			'teams'    => array( 'url' ),
			'telegram' => array( 'bot_token' ),
			'webhook'  => array( 'url', 'signing_secret' ),
		);
		return isset( $map[ $type ] ) ? $map[ $type ] : array();
	}

	/**
	 * The presets: name and the events they cover ("Logger:key"; "Logger:*" for a whole kind).
	 *
	 * @return array<string,array{0:string,1:string[]}>
	 */
	public static function presets() {
		return array(
			'security'      => array(
				__( 'Security: users created, deleted or edited, roles, passwords, application passwords, sessions, file edits', 'doctorx-hardening' ),
				array( 'SimpleUserLogger:user_created', 'SimpleUserLogger:user_deleted', 'SimpleUserLogger:user_updated_profile', 'SimpleUserLogger:user_role_updated', 'SimpleUserLogger:user_role_added', 'SimpleUserLogger:user_role_removed', 'SimpleUserLogger:user_requested_password_reset_link', 'SimpleUserLogger:user_password_reseted', 'SimpleUserLogger:user_application_password_created', 'SimpleUserLogger:user_application_password_revoked', 'SimpleUserLogger:user_session_destroy_everywhere', 'FileEditsLogger:theme_file_edited', 'FileEditsLogger:plugin_file_edited', 'DoctorXHardening:two_step_user_off', 'DoctorXHardening:two_step_site_off', 'CoreFilesLogger:core_files_modified' ),
			),
			'content'       => array(
				__( 'Content: posts and pages created, updated, trashed, restored or deleted. Media added, edited or deleted', 'doctorx-hardening' ),
				array( 'SimplePostLogger:post_created', 'SimplePostLogger:post_updated', 'SimplePostLogger:post_deleted', 'SimplePostLogger:post_trashed', 'SimplePostLogger:post_restored', 'SimpleMediaLogger:attachment_created', 'SimpleMediaLogger:attachment_updated', 'SimpleMediaLogger:attachment_deleted' ),
			),
			'updates'       => array(
				__( 'WordPress, plugin and theme installs, updates, activations and failures', 'doctorx-hardening' ),
				array( 'SimpleCoreUpdatesLogger:core_updated', 'SimpleCoreUpdatesLogger:core_auto_updated', 'SimpleCoreUpdatesLogger:core_update_failed', 'SimplePluginLogger:plugin_activated', 'SimplePluginLogger:plugin_deactivated', 'SimplePluginLogger:plugin_installed', 'SimplePluginLogger:plugin_installed_failed', 'SimplePluginLogger:plugin_deleted', 'SimplePluginLogger:plugin_updated', 'SimplePluginLogger:plugin_update_failed', 'SimplePluginLogger:plugin_bulk_updated', 'SimplePluginLogger:plugin_bulk_updated_failed', 'SimpleThemeLogger:theme_switched', 'SimpleThemeLogger:theme_installed', 'SimpleThemeLogger:theme_deleted', 'SimpleThemeLogger:theme_updated', 'SimpleThemeLogger:theme_update_failed' ),
			),
			'failed_logins' => array(
				__( 'Failed sign-ins', 'doctorx-hardening' ),
				array( 'SimpleUserLogger:user_login_failed', 'SimpleUserLogger:user_unknown_login_failed', 'SimpleUserLogger:user_two_factor_login_failed', 'SimpleUserLogger:user_application_password_login_failed' ),
			),
			'plugin_installs' => array(
				__( 'Plugins installed', 'doctorx-hardening' ),
				array( 'SimplePluginLogger:plugin_installed' ),
			),
			'admin_role'    => array(
				__( 'Somebody made an administrator', 'doctorx-hardening' ),
				array( 'SimpleUserLogger:user_role_updated', 'SimpleUserLogger:user_role_added', 'SimpleUserLogger:user_created', 'SimpleUserLogger:user_updated_profile' ),
			),
		);
	}

	/** @param array $s Settings. */
	public static function init( array $s ) {
		// Nothing to hook: consider() is called by the record for each event written while alerts are on.
	}

	/**
	 * Does an event match a rule?
	 *
	 * @param array  $rule The rule.
	 * @param object $row  The event.
	 * @return bool
	 */
	public static function matches( array $rule, $row ) {
		$pair = $row->logger . ':' . $row->message_key;
		if ( ! empty( $rule['preset'] ) ) {
			$p = self::presets();
			if ( ! isset( $p[ $rule['preset'] ] ) || ! in_array( $pair, $p[ $rule['preset'] ][1], true ) ) {
				return false;
			}
			if ( 'admin_role' === $rule['preset'] ) {
				$ctx = DoctorX_Hardening_Activity::context( $row );
				$hay = strtolower( (string) wp_json_encode( array_intersect_key( $ctx, array_flip( array( 'new_role', 'roles', 'created_user_role', 'user_added_roles' ) ) ) ) );
				if ( false === strpos( $hay, 'administrator' ) ) {
					return false;
				}
			}
			return true;
		}
		if ( ! empty( $rule['loggers'] ) && ! in_array( (string) $row->logger, (array) $rule['loggers'], true ) ) {
			return false;
		}
		if ( ! empty( $rule['keys'] ) && ! in_array( $pair, (array) $rule['keys'], true ) && ! in_array( (string) $row->message_key, (array) $rule['keys'], true ) ) {
			return false;
		}
		if ( ! empty( $rule['level'] ) && DoctorX_Hardening_Activity_Forward::severity( $row->level ) > DoctorX_Hardening_Activity_Forward::severity( $rule['level'] ) ) {
			return false; // Less serious than the rule's lowest level.
		}
		if ( ! empty( $rule['initiators'] ) && ! in_array( (string) $row->initiator, (array) $rule['initiators'], true ) ) {
			return false;
		}
		if ( ! empty( $rule['roles'] ) ) {
			$ctx  = DoctorX_Hardening_Activity::context( $row );
			$role = isset( $ctx['_user_role'] ) ? (string) $ctx['_user_role'] : '';
			if ( '' === $role && $row->user_id ) {
				$role = (string) implode( ',', DoctorX_Hardening_Activity::roles_of( (int) $row->user_id ) );
			}
			if ( ! array_intersect( explode( ',', $role ), (array) $rule['roles'] ) ) {
				return false;
			}
		}
		if ( ! empty( $rule['user'] ) && (string) $rule['user'] !== (string) $row->user_login && (string) $rule['user'] !== (string) $row->user_id ) {
			return false;
		}
		if ( ! empty( $rule['object_id'] ) && (int) $rule['object_id'] !== (int) $row->object_id ) {
			return false;
		}
		if ( isset( $rule['text'] ) && '' !== trim( (string) $rule['text'] ) ) {
			$hay = strtolower( DoctorX_Hardening_Activity::text( $row ) . ' ' . $row->object_name . ' ' . $row->user_login . ' ' . $row->names );
			foreach ( preg_split( '/\s+/', strtolower( trim( (string) $rule['text'] ) ) ) as $w ) {
				if ( false === strpos( $hay, $w ) ) {
					return false;
				}
			}
		}
		return ! empty( $rule['loggers'] ) || ! empty( $rule['keys'] ) || ! empty( $rule['level'] ) || ! empty( $rule['initiators'] ) || ! empty( $rule['roles'] ) || ! empty( $rule['user'] ) || ! empty( $rule['object_id'] ) || ( isset( $rule['text'] ) && '' !== trim( (string) $rule['text'] ) ); // A rule with no condition matches nothing.
	}

	/**
	 * An event was written: queue an alert for every rule it matches.
	 *
	 * @param object $row The event.
	 */
	public static function consider( $row ) {
		$s = DoctorX_Hardening_Activity::settings();
		if ( empty( $s['alerts'] ) ) {
			return;
		}
		$n = (int) $row->count;
		if ( $n > 1 && ! in_array( $n, array( 10, 100, 1000, 10000, 100000 ), true ) ) {
			return; // A repeat counted on an earlier event: only at these marks.
		}
		foreach ( (array) $s['alert_rules'] as $id => $rule ) {
			if ( is_array( $rule ) && ! empty( $rule['on'] ) && ! empty( $rule['dest'] ) && self::matches( $rule, $row ) ) {
				self::$queue[] = array( (string) $id, $row );
			}
		}
		if ( self::$queue && ! self::$hooked ) {
			self::$hooked = true;
			add_action( 'shutdown', array( __CLASS__, 'flush' ), 9998 );
		}
	}

	/** Send the queued alerts (at the end of the request; tests call it directly). */
	public static function flush() {
		$queue       = self::$queue;
		self::$queue = array();
		if ( ! $queue ) {
			return;
		}
		$s = DoctorX_Hardening_Activity::settings();
		if ( empty( $s['alerts'] ) ) {
			return;
		}
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return; // A copy of a site that must not send (DOCTORX_HARDENING_MAY_CONNECT): no alert goes anywhere.
		}
		DoctorX_Hardening_Activity_Forward::let_the_visitor_go();
		wp_cache_delete( self::STATE, 'options' ); // Other requests count too: read what they wrote.
		$state = get_option( self::STATE, array() );
		$state = is_array( $state ) ? $state : array();
		$hour  = gmdate( 'YmdH' );
		$until = microtime( true ) + (float) apply_filters( 'doctorx_hardening_activity_alert_seconds', 8 );
		foreach ( $queue as $i => $item ) {
			list( $rid, $row ) = $item;
			if ( ! isset( $s['alert_rules'][ $rid ] ) ) {
				continue;
			}
			$rule = $s['alert_rules'][ $rid ];
			$max  = isset( $rule['max_hour'] ) ? max( 1, (int) $rule['max_hour'] ) : 20;
			$rs   = isset( $state['rules'][ $rid ] ) ? $state['rules'][ $rid ] : array( 'hour' => '', 'n' => 0, 'held' => 0 );
			if ( $rs['hour'] !== $hour ) {
				$rs['hour'] = $hour;
				$rs['n']    = 0;
			}
			if ( $i >= 50 || microtime( true ) > $until || ! self::reserve( (string) $rid, $hour, $max ) ) {
				++$rs['held'];
				$state['rules'][ $rid ] = $rs;
				continue;
			}
			++$rs['n'];
			$held       = (int) $rs['held'];
			$rs['held'] = 0;
			$state['rules'][ $rid ] = $rs;
			foreach ( (array) $rule['dest'] as $did ) {
				if ( ! isset( $s['alert_dest'][ $did ] ) || ! is_array( $s['alert_dest'][ $did ] ) ) {
					continue;
				}
				$res = self::send( (string) $did, $s['alert_dest'][ $did ], self::message( $rule, $row, $held ), $row, $rule );
				$st  = isset( $state['dest'][ $did ] ) ? $state['dest'][ $did ] : array();
				if ( true === $res ) {
					$st['ok_at'] = time();
					$st['sent']  = ( isset( $st['sent'] ) ? (int) $st['sent'] : 0 ) + 1;
				} else {
					$st['fail_at'] = time();
					$st['error']   = mb_substr( (string) $res, 0, 300 );
				}
				$state['dest'][ $did ] = $st;
			}
		}
		update_option( self::STATE, $state, false );
	}

	/**
	 * Count one alert of a rule in this hour, in one SQL statement (requests at the same moment each get their own
	 * number), and say whether it is within the rule's hourly limit. A flood of requests can never send more.
	 *
	 * @param string $rid  Rule.
	 * @param string $hour gmdate( 'YmdH' ).
	 * @param int    $max  The limit.
	 * @return bool
	 */
	private static function reserve( $rid, $hour, $max ) {
		global $wpdb;
		$name = self::COUNT . $rid;
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off') ON DUPLICATE KEY UPDATE option_value = IF( SUBSTRING_INDEX( option_value, ':', 1 ) = %s, CONCAT( %s, ':', CAST( SUBSTRING_INDEX( option_value, ':', -1 ) AS UNSIGNED ) + 1 ), %s )", $name, $hour . ':1', $hour, $hour, $hour . ':1' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$v = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		wp_cache_delete( $name, 'options' );
		$n = (int) substr( (string) strrchr( $v, ':' ), 1 );
		return 0 === strpos( $v, $hour . ':' ) && $n >= 1 && $n <= (int) $max;
	}

	/**
	 * The alert in words.
	 *
	 * @param array  $rule Rule.
	 * @param object $row  Event.
	 * @param int    $held Alerts of this rule held back since the last one sent.
	 * @return array{subject:string,text:string,url:string}
	 */
	public static function message( array $rule, $row, $held = 0 ) {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$what = DoctorX_Hardening_Activity::text( $row ) . ( (int) $row->count > 1 ? ' × ' . (int) $row->count : '' );
		$who  = DoctorX_Hardening_Activity::who( $row );
		$when = DoctorX_Hardening_Activity::when( $row->last_at, 'Y-m-d H:i:s T' );
		$url  = DoctorX_Hardening_Activity_Admin::url() . '#drx-a-' . (int) $row->id;
		$name = isset( $rule['name'] ) && '' !== (string) $rule['name'] ? (string) $rule['name'] : __( 'Alert', 'doctorx-hardening' );
		$text = $who . ': ' . $what . "\n" . $when . ( '' !== (string) $row->ip ? ' · ' . $row->ip : '' ) . ' · ' . DoctorX_Hardening_Activity::logger_name( $row->logger ) . ' · ' . $row->level;
		if ( $held > 0 ) {
			/* translators: %d: number of alerts */
			$text .= "\n" . sprintf( _n( '(%d more alert of this rule was held back in the last hour.)', '(%d more alerts of this rule were held back in the last hour.)', $held, 'doctorx-hardening' ), $held );
		}
		return array(
			/* translators: 1: site name, 2: rule name */
			'subject' => sprintf( __( '[%1$s] %2$s', 'doctorx-hardening' ), $site, $name ),
			'text'    => $text,
			'url'     => $url,
		);
	}

	/**
	 * Words for a channel that reads Markdown (Discord, Teams), shown as typed: each Markdown sign gets a backslash,
	 * so a name somebody tried cannot become a link with other words, bold text or a code block.
	 *
	 * @param string $text Words.
	 * @return string
	 */
	public static function md_plain( $text ) {
		return (string) preg_replace( '/([\\\\`*_~|\[\]()<>#])/', '\\\\$1', (string) $text );
	}

	/**
	 * Send one alert to one destination.
	 *
	 * @param string $id   Destination id.
	 * @param array  $d    Destination.
	 * @param array  $m    message().
	 * @param object $row  Event.
	 * @param array  $rule Rule.
	 * @return true|string
	 */
	public static function send( $id, array $d, array $m, $row, array $rule ) {
		$sec  = static function ( $f ) use ( $id ) {
			return DoctorX_Hardening_Activity_Vault::get( 'alert:' . $id . ':' . $f );
		};
		$type = isset( $d['type'] ) ? (string) $d['type'] : '';
		$full = $m['subject'] . "\n" . $m['text'] . "\n" . $m['url'];
		switch ( $type ) {
			case 'email':
				$to = array();
				foreach ( preg_split( '/[\s,;]+/', isset( $d['to'] ) ? (string) $d['to'] : '' ) as $e ) {
					if ( is_email( $e ) ) {
						$to[] = $e;
					}
				}
				if ( ! $to ) {
					return __( 'No email address is set.', 'doctorx-hardening' );
				}
				return wp_mail( $to, $m['subject'], $m['text'] . "\n\n" . $m['url'] ) ? true : __( 'WordPress could not send the email.', 'doctorx-hardening' );
			case 'slack':
			case 'teams':
				$url = $sec( 'url' );
				// Slack reads <...> as links and mentions (<!channel>): words from the event (a name somebody tried) are
				// escaped as Slack asks, so they cannot ping a channel or hide a link (review 1).
				// Teams shows Markdown: the event's words are escaped so a typed name like [Reset](https://x) is no link.
				$txt = 'slack' === $type ? str_replace( array( '&', '<', '>' ), array( '&amp;', '&lt;', '&gt;' ), $full ) : self::md_plain( $m['subject'] . "\n" . $m['text'] ) . "\n" . $m['url'];
				return DoctorX_Hardening_Activity_Forward::valid_url( $url ) ? DoctorX_Hardening_Activity_Forward::http( $url, array( 'text' => $txt ) ) : __( 'No valid webhook address is kept.', 'doctorx-hardening' );
			case 'discord':
				$url = $sec( 'url' );
				// Discord shows Markdown too: the event's words are escaped the same way, the record's own address is not.
				$txt = self::md_plain( $m['subject'] . "\n" . $m['text'] ) . "\n" . $m['url'];
				return DoctorX_Hardening_Activity_Forward::valid_url( $url ) ? DoctorX_Hardening_Activity_Forward::http( $url, array( 'content' => mb_substr( $txt, 0, 1990 ), 'allowed_mentions' => array( 'parse' => array() ) ) ) : __( 'No valid webhook address is kept.', 'doctorx-hardening' );
			case 'telegram':
				$token = $sec( 'bot_token' );
				$chat  = isset( $d['chat_id'] ) ? trim( (string) $d['chat_id'] ) : '';
				if ( ! preg_match( '/^\d+:[A-Za-z0-9_-]{20,}$/', $token ) || '' === $chat ) {
					return __( 'The bot token or the chat id is missing.', 'doctorx-hardening' );
				}
				return DoctorX_Hardening_Activity_Forward::http( 'https://api.telegram.org/bot' . $token . '/sendMessage', array( 'chat_id' => $chat, 'text' => mb_substr( $full, 0, 4000 ), 'disable_web_page_preview' => true ) );
			case 'webhook':
				$url = $sec( 'url' );
				if ( ! DoctorX_Hardening_Activity_Forward::valid_url( $url ) ) {
					return __( 'No valid webhook address is kept.', 'doctorx-hardening' );
				}
				$body    = wp_json_encode( array( 'site' => home_url( '/' ), 'rule' => isset( $rule['name'] ) ? (string) $rule['name'] : '', 'subject' => $m['subject'], 'text' => $m['text'], 'url' => $m['url'], 'event' => DoctorX_Hardening_Activity_Forward::event( $row ) ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR );
				$secret  = $sec( 'signing_secret' );
				$headers = '' !== $secret ? array( 'X-DRX-Signature' => 'sha256=' . hash_hmac( 'sha256', $body, $secret ) ) : array();
				return DoctorX_Hardening_Activity_Forward::http( $url, $body, $headers );
		}
		return __( 'Unknown kind of destination.', 'doctorx-hardening' );
	}

	/**
	 * Send a test alert to a destination now (the settings screen's "Send a test").
	 *
	 * @param string $id Destination.
	 * @return true|string
	 */
	public static function test( $id ) {
		$s = DoctorX_Hardening_Activity::settings();
		if ( ! isset( $s['alert_dest'][ $id ] ) ) {
			return __( 'There is no such destination.', 'doctorx-hardening' );
		}
		if ( ! DoctorX_Hardening_Activity_Forward::may_send() ) {
			return DoctorX_Hardening_Activity_Forward::off_text();
		}
		$me  = wp_get_current_user();
		$row = (object) array(
			'id' => 0, 'created_at' => gmdate( 'Y-m-d H:i:s' ), 'last_at' => gmdate( 'Y-m-d H:i:s' ), 'logger' => DoctorX_Hardening_Activity::OWN, 'level' => 'info',
			'message_key' => 'alert_test', 'message' => 'This is a test alert from the activity record.', 'initiator' => 'wp_user', 'user_id' => (int) $me->ID,
			'user_login' => (string) $me->user_login, 'object_type' => '', 'object_id' => 0, 'object_name' => '', 'ip' => '', 'xff' => '', 'ua' => '', 'via' => 'web',
			'count' => 1, 'names' => '', 'context' => '{}', 'sticky' => 0,
		);
		$rule  = array( 'name' => __( 'Test', 'doctorx-hardening' ) );
		$res   = self::send( (string) $id, $s['alert_dest'][ $id ], self::message( $rule, $row ), $row, $rule );
		$state = get_option( self::STATE, array() );
		$state = is_array( $state ) ? $state : array();
		$st    = isset( $state['dest'][ $id ] ) ? $state['dest'][ $id ] : array();
		if ( true === $res ) {
			$st['ok_at'] = time();
		} else {
			$st['fail_at'] = time();
			$st['error']   = mb_substr( (string) $res, 0, 300 );
		}
		$state['dest'][ $id ] = $st;
		update_option( self::STATE, $state, false );
		return $res;
	}

	/** @return array Destination id => status. */
	public static function status() {
		$s = get_option( self::STATE, array() );
		return is_array( $s ) && isset( $s['dest'] ) ? (array) $s['dest'] : array();
	}

	/**
	 * A rule made from the record's filters ("Alert me about events like these").
	 *
	 * @param array $f The filters (logger, level, initiator, search, message_key, user, object_id).
	 * @return array The rule (not yet saved).
	 */
	public static function rule_from_filters( array $f ) {
		$rule = array( 'on' => 1, 'dest' => array(), 'max_hour' => 20 );
		if ( ! empty( $f['logger'] ) ) {
			$rule['loggers'] = array( (string) $f['logger'] );
		}
		if ( ! empty( $f['message_key'] ) ) {
			$rule['keys'] = array( (string) $f['message_key'] );
		}
		if ( ! empty( $f['level'] ) ) {
			$rule['level'] = (string) $f['level'];
		}
		if ( ! empty( $f['initiator'] ) ) {
			$rule['initiators'] = array( (string) $f['initiator'] );
		}
		if ( ! empty( $f['search'] ) ) {
			$rule['text'] = (string) $f['search'];
		}
		if ( ! empty( $f['user'] ) ) {
			$rule['user'] = (string) $f['user'];
		}
		if ( ! empty( $f['object_id'] ) ) {
			$rule['object_id'] = (int) $f['object_id'];
		}
		/* translators: %s: what the filters were */
		$rule['name'] = sprintf( __( 'Like the search: %s', 'doctorx-hardening' ), mb_substr( implode( ', ', array_map( 'strval', array_filter( array_intersect_key( $f, array_flip( array( 'logger', 'message_key', 'level', 'initiator', 'search', 'user', 'object_id' ) ) ) ) ) ), 0, 80 ) );
		return $rule;
	}
}
