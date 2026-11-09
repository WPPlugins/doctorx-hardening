<?php
/**
 * Bring Simple History's events into the activity record: every row of {prefix}simple_history with its details
 * from {prefix}simple_history_contexts, keeping the date, the logger and message key, the level, who did it
 * (initiator and user), the addresses (IP and X-Forwarded-For), the browser, the XML-RPC flag and the
 * "occasions" mark that groups repeated events.
 *
 * Each Simple History row becomes one event, marked with its id (sh_id, a unique key): running the import again
 * brings in only rows that are new since, and never a row twice. Simple History's tables are only read.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Import {

	const BATCH = 500;

	/** @return string[] Simple History's two tables on this site. */
	public static function tables() {
		global $wpdb;
		return array( $wpdb->prefix . 'simple_history', $wpdb->prefix . 'simple_history_contexts' );
	}

	/** @return int How many events Simple History's table holds (0 when there is no such table). */
	public static function source_count() {
		global $wpdb;
		list( $main ) = self::tables();
		if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $main ) ) ) !== $main ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return 0;
		}
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $main ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Import, in batches of 500.
	 *
	 * @return array { imported: int, skipped: int }
	 */
	public static function run() {
		global $wpdb;
		$done = array( 'imported' => 0, 'skipped' => 0 );
		if ( self::source_count() < 1 ) {
			return $done;
		}
		if ( (int) get_option( DoctorX_Hardening_Activity::DB_OPTION, 0 ) < DoctorX_Hardening_Activity::DB_VERSION ) {
			DoctorX_Hardening_Activity::install();
		}
		list( $main, $ctx_table ) = self::tables();
		$table                    = DoctorX_Hardening_Activity::table();
		$has_ctx                  = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $ctx_table ) ) ) === $ctx_table; // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$last                     = 0;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		while ( true ) {
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE id > %d ORDER BY id LIMIT %d', $main, $last, self::BATCH ) );
			if ( ! $rows ) {
				break;
			}
			$ids  = array_map( 'intval', wp_list_pluck( $rows, 'id' ) );
			$last = max( $ids );
			$have = array_map( 'intval', $wpdb->get_col( $wpdb->prepare( 'SELECT sh_id FROM %i WHERE sh_id IN (' . implode( ',', array_fill( 0, count( $ids ), '%d' ) ) . ')', array_merge( array( $table ), $ids ) ) ) );
			$ctx  = array();
			if ( $has_ctx ) {
				foreach ( $wpdb->get_results( $wpdb->prepare( 'SELECT history_id, `key`, value FROM %i WHERE history_id IN (' . implode( ',', array_fill( 0, count( $ids ), '%d' ) ) . ') ORDER BY context_id', array_merge( array( $ctx_table ), $ids ) ) ) as $c ) {
					$ctx[ (int) $c->history_id ][ (string) $c->key ] = (string) $c->value;
				}
			}
			$values = array();
			foreach ( $rows as $r ) {
				if ( in_array( (int) $r->id, $have, true ) ) {
					++$done['skipped'];
					continue;
				}
				$values[] = self::map( $r, isset( $ctx[ (int) $r->id ] ) ? $ctx[ (int) $r->id ] : array() );
			}
			if ( $values ) {
				// One INSERT IGNORE for the whole batch, as fast as before: each event's values go through prepare() in
				// its own row, the table's name through %i (an event brought in meanwhile by another run is left as it is).
				$prepared_rows = array();
				foreach ( $values as $v ) {
					$prepared_rows[] = $wpdb->prepare(
						'(%s, %s, %s, %s, %s, %s, %s, %d, %s, %d, %s, %d, %s, %s, %s, %s, %s, %s, %d, %s, %s, %d)',
						$v['created_at'],
						$v['last_at'],
						$v['logger'],
						$v['level'],
						$v['message_key'],
						$v['message'],
						$v['initiator'],
						$v['user_id'],
						$v['user_login'],
						$v['sticky'],
						$v['object_type'],
						$v['object_id'],
						$v['object_name'],
						$v['ip'],
						$v['xff'],
						$v['ua'],
						$v['via'],
						$v['occasions_id'],
						$v['count'],
						$v['names'],
						$v['context'],
						$v['sh_id']
					);
				}
				$n = (int) $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (created_at, last_at, logger, level, message_key, message, initiator, user_id, user_login, sticky, object_type, object_id, object_name, ip, xff, ua, via, occasions_id, count, names, context, sh_id) VALUES ', $table ) . implode( ',', $prepared_rows ) );
				$done['imported'] += $n;
				$done['skipped']  += count( $values ) - $n;
			}
		}
		// Rows brought in by an earlier version: the text "null" taken out of who did it.
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET user_login = '' WHERE sh_id IS NOT NULL AND user_login = 'null'", $table ) );
		// phpcs:enable
		if ( $done['imported'] > 0 ) {
			DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'imported_simple_history', 'info', array( 'num_rows' => $done['imported'] ) );
		}
		return $done;
	}

	/**
	 * One Simple History row as an event.
	 *
	 * @param object $r   The row.
	 * @param array  $ctx Its details.
	 * @return array Column => value (ints stay ints for the placeholders).
	 */
	public static function map( $r, array $ctx ) {
		// Simple History writes the text "null" for the user of an automatic event: that is nobody.
		foreach ( array( '_user_id', '_user_login', '_user_email', '_user_role' ) as $k ) {
			if ( isset( $ctx[ $k ] ) && ( 'null' === $ctx[ $k ] || '' === $ctx[ $k ] ) ) {
				unset( $ctx[ $k ] );
			}
		}
		$ctx = DoctorX_Hardening_Activity::clean_deep( $ctx );
		$key = isset( $ctx['_message_key'] ) ? (string) $ctx['_message_key'] : '';
		$xff = array();
		foreach ( $ctx as $k => $v ) {
			if ( 0 === strpos( (string) $k, '_server_http_x_forwarded_for_' ) ) {
				$xff[] = (string) $v;
			}
		}
		$ua = isset( $ctx['server_http_user_agent'] ) ? $ctx['server_http_user_agent'] : ( isset( $ctx['_server_http_user_agent'] ) ? $ctx['_server_http_user_agent'] : '' );
		$via = 'web';
		if ( ! empty( $ctx['_xmlrpc_request'] ) ) {
			$via = 'xmlrpc';
		} elseif ( ! empty( $ctx['_rest_api_request'] ) ) {
			$via = 'rest';
		} elseif ( 'wp_cli' === (string) $r->initiator ) {
			$via = 'cli';
		} elseif ( ! empty( $ctx['_wp_cron_running'] ) ) {
			$via = 'cron';
		}
		$name = '';
		if ( isset( $ctx['failed_username'] ) ) {
			$name = (string) $ctx['failed_username'];
		} elseif ( false !== strpos( $key, 'login_failed' ) && isset( $ctx['login'] ) ) {
			$name = (string) $ctx['login'];
		}
		$obj = self::object( (string) $r->logger, $ctx );
		return array(
			'created_at'   => (string) $r->date,
			'last_at'      => (string) $r->date,
			'logger'       => mb_substr( (string) $r->logger, 0, 40 ),
			'level'        => mb_substr( (string) $r->level, 0, 20 ),
			'message_key'  => mb_substr( $key, 0, 80 ),
			'message'      => mb_substr( (string) $r->message, 0, 255 ),
			'initiator'    => mb_substr( (string) $r->initiator, 0, 16 ),
			'user_id'      => isset( $ctx['_user_id'] ) ? (int) $ctx['_user_id'] : 0,
			'user_login'   => mb_substr( isset( $ctx['_user_login'] ) ? (string) $ctx['_user_login'] : '', 0, 60 ),
			'sticky'       => isset( $ctx['_sticky'] ) && 'null' !== $ctx['_sticky'] && '' !== $ctx['_sticky'] ? 1 : 0, // Pinned in Simple History.
			'object_type'  => mb_substr( $obj[0], 0, 40 ),
			'object_id'    => (int) $obj[1],
			'object_name'  => mb_substr( $obj[2], 0, 255 ),
			'ip'           => mb_substr( isset( $ctx['_server_remote_addr'] ) ? (string) $ctx['_server_remote_addr'] : '', 0, 45 ),
			'xff'          => mb_substr( implode( ', ', $xff ), 0, 255 ),
			'ua'           => mb_substr( (string) $ua, 0, 255 ),
			'via'          => $via,
			'occasions_id' => mb_substr( (string) $r->occasionsID, 0, 32 ),
			'count'        => 1,
			'names'        => mb_substr( str_replace( ',', ' ', $name ), 0, 1000 ),
			'context'      => (string) wp_json_encode( $ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ),
			'sh_id'        => (int) $r->id,
		);
	}

	/** What an event is about, from its details: type, id, name. */
	private static function object( $logger, array $c ) {
		$pick = static function ( $k ) use ( $c ) {
			return isset( $c[ $k ] ) ? (string) $c[ $k ] : '';
		};
		switch ( $logger ) {
			case 'SimplePostLogger':
			case 'SiteEditorLogger':
				return array( $pick( 'post_type' ), (int) $pick( 'post_id' ), $pick( 'post_title' ) );
			case 'SimpleMediaLogger':
				return array( 'attachment', (int) $pick( 'attachment_id' ), $pick( 'attachment_title' ) );
			case 'SimplePluginLogger':
				return array( 'plugin', 0, '' !== $pick( 'plugin_name' ) ? $pick( 'plugin_name' ) : $pick( 'plugin_slug' ) );
			case 'AvailableUpdatesLogger':
				return '' !== $pick( 'plugin_name' ) ? array( 'plugin', 0, $pick( 'plugin_name' ) ) : ( '' !== $pick( 'theme_name' ) ? array( 'theme', 0, $pick( 'theme_name' ) ) : array( 'core', 0, 'WordPress' ) );
			case 'SimpleThemeLogger':
				return array( 'theme', 0, $pick( 'theme_name' ) );
			case 'SimpleCategoriesLogger':
				return array( 'term', (int) $pick( 'term_id' ), '' !== $pick( 'term_name' ) ? $pick( 'term_name' ) : $pick( 'to_term_name' ) );
			case 'SimpleMenuLogger':
				return array( 'menu', (int) $pick( 'menu_id' ), $pick( 'menu_name' ) );
			case 'SimpleCommentsLogger':
				return array( 'comment', (int) $pick( 'comment_ID' ), $pick( 'comment_post_title' ) );
			case 'SimpleUserLogger':
				foreach ( array( 'edited_user', 'created_user', 'deleted_user' ) as $p ) {
					if ( '' !== $pick( $p . '_id' ) ) {
						return array( 'user', (int) $pick( $p . '_id' ), $pick( $p . '_login' ) );
					}
				}
				if ( '' !== $pick( 'login_id' ) ) {
					return array( 'user', (int) $pick( 'login_id' ), $pick( 'login' ) );
				}
				if ( '' !== $pick( 'user_id' ) ) {
					return array( 'user', (int) $pick( 'user_id' ), $pick( 'user_login' ) );
				}
				return array( '', 0, '' );
		}
		return array( '', 0, '' );
	}
}
