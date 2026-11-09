<?php
/**
 * The rest of Simple History free 5.36 and Premium that 0.4 did not have, each behind its own switch:
 *
 *   - richer record screen: times "5 minutes ago", a table of what changed (before / after), image previews,
 *     people and initiator cards (last sign-in, last activity, address, browser, events today / this week / in all),
 *     date presets, message types, "leave out" filters, address ranges, a box of failed emails;
 *   - since your last visit: what is new is marked, and a notice says when new events arrive while the screen is open;
 *   - notes on events; entries added by hand (with a date in the past);
 *   - backfill: events made from existing posts, pages, media and users (any number, by type and dates);
 *   - detective mode: the request's details on every event (Simple History's keys; no form fields in this edition);
 *   - command palette commands, an editor panel per post type, a History column in post lists, "Events for this page"
 *     in the admin bar, the record in each site's My Sites menu (multisite), the Abilities API for AI agents;
 *   - the "oldest events will soon be removed" notice.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Tools {

	const SEEN_META = 'drxh_activity_seen_id';

	/** Simple History's list of field-name parts whose values are masked (Helpers::get_sensitive_field_names()). */
	const SENSITIVE = array( 'pass', 'pwd', 'token', 'secret', 'authoriz', 'api_key', 'apikey', 'private_key', 'privatekey', 'access_key', 'consumer_key', 'license_key', 'oauth', 'credential', 'bearer', 'session', 'card', 'cc_num', 'ccnum', 'credit', 'cvv', 'cvc', 'key', 'nonce',
		// Review 1: sign-in codes (two-step, one-time and backup codes: this plugin's own drx_code and drxh2fa, Two
		// Factor's authcode), card fields named as browsers fill them (cc-number, cc-csc, cc-exp), cookies, signatures.
		'code', '2fa', 'otp', 'totp', 'mfa', 'cc-', 'cc_', 'csc', 'cookie', 'signature', 'salt', 'iban', 'account_number' );

	/**
	 * Hook what is switched on.
	 *
	 * @param array $s Settings.
	 */
	public static function init( array $s ) {
		if ( ! empty( $s['notes'] ) || ! empty( $s['entries'] ) ) {
			add_action( 'admin_post_drxh_activity_note', array( __CLASS__, 'note_post' ) );
			add_action( 'admin_post_drxh_activity_entry', array( __CLASS__, 'entry_post' ) );
		}
		if ( ! empty( $s['palette'] ) ) {
			add_action( 'admin_enqueue_scripts', array( __CLASS__, 'palette' ) );
		}
		if ( ! empty( $s['post_panel'] ) ) {
			add_action( 'enqueue_block_editor_assets', array( __CLASS__, 'post_panel' ) );
		}
		if ( ! empty( $s['post_column'] ) ) {
			add_action( 'admin_init', array( __CLASS__, 'columns' ) );
		}
		if ( ! empty( $s['this_page'] ) ) {
			add_action( 'admin_bar_menu', array( __CLASS__, 'this_page' ), 81 );
		}
		if ( ! empty( $s['network_bar'] ) && is_multisite() ) {
			add_action( 'admin_bar_menu', array( __CLASS__, 'network_bar' ), 90 );
		}
		if ( ! empty( $s['abilities'] ) ) {
			add_action( 'wp_abilities_api_categories_init', array( __CLASS__, 'ability_category' ) );
			add_action( 'wp_abilities_api_init', array( __CLASS__, 'abilities' ) );
		}
		add_action( 'admin_post_drxh_activity_backfill', array( __CLASS__, 'backfill_post' ) );
		add_action( 'admin_post_drxh_activity_map', array( 'DoctorX_Hardening_Activity_Geo', 'google_map' ) );
		// The REST routes are listed in /wp-json/ for everybody: they are added only when "rest_more" is switched on.
		// The record's own screen asks for new events through admin-ajax.php (not listed anywhere).
		if ( ! empty( $s['rest_more'] ) ) {
			add_action( 'rest_api_init', array( __CLASS__, 'rest' ) );
		}
		if ( ! empty( $s['since_visit'] ) ) {
			add_action( 'wp_ajax_drxh_activity_has_updates', array( __CLASS__, 'ajax_has_updates' ) );
		}
	}

	/* ------------------------------------------------------------------ detective mode */

	/**
	 * The request's details for an event (Simple History's detective_mode_* keys; secrets masked).
	 *
	 * @return array
	 */
	public static function detective() {
		global $wp_current_filter;
		$d = array();
		foreach ( array( 'HTTP_HOST', 'REQUEST_URI', 'REQUEST_METHOD', 'CONTENT_TYPE', 'SCRIPT_FILENAME', 'SCRIPT_NAME', 'PHP_SELF', 'HTTP_ORIGIN', 'HTTP_USER_AGENT', 'REMOTE_ADDR', 'REQUEST_TIME' ) as $k ) {
			if ( isset( $_SERVER[ $k ] ) && is_scalar( $_SERVER[ $k ] ) ) {
				$v = sanitize_text_field( wp_unslash( (string) $_SERVER[ $k ] ) );
				if ( 'REQUEST_URI' === $k ) {
					$v = self::mask_query( $v );
				}
				$d[ 'detective_mode_server_' . strtolower( $k ) ] = mb_substr( $v, 0, 1000 );
			}
		}
		// WordPress.org edition: the request's own fields ($_GET, $_POST, $_FILES) are not recorded, only the server's
		// details above, the hook and the code that called.
		$d['detective_mode_current_filter']  = implode( ', ', (array) $wp_current_filter );
		$d['detective_mode_debug_backtrace'] = wp_debug_backtrace_summary( null, 0, true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_wp_debug_backtrace_summary -- detective mode (off unless switched on) records which code caused an event.
		$d['detective_mode_is_admin']        = is_admin();
		$d['detective_mode_doing_ajax']      = wp_doing_ajax();
		$d['detective_mode_doing_cron']      = wp_doing_cron();
		$d['detective_mode_wp_cli']          = defined( 'WP_CLI' ) && WP_CLI;
		$d['detective_mode_is_multisite']    = is_multisite();
		$d['detective_mode_php_sapi_name']   = PHP_SAPI;
		if ( isset( $GLOBALS['argv'] ) && is_array( $GLOBALS['argv'] ) ) {
			$d['detective_mode_command_line_arguments'] = implode(
				' ',
				array_map(
					static function ( $a ) {
						return preg_match( '/^--?([^=]+)=/', (string) $a, $m ) && self::sensitive( $m[1] ) ? '--' . $m[1] . '=***' : (string) $a;
					},
					$GLOBALS['argv']
				)
			);
		}
		return $d;
	}

	/** @return bool Is this field name one whose value must not be kept? */
	public static function sensitive( $name ) {
		$name = strtolower( (string) $name );
		/**
		 * The field-name parts whose values detective mode masks.
		 *
		 * @param string[] $parts Lower-case parts (a field matches when its name contains one).
		 */
		foreach ( (array) apply_filters( 'doctorx_hardening_activity_sensitive_fields', self::SENSITIVE ) as $part ) {
			if ( '' !== $part && false !== strpos( $name, $part ) ) {
				return true;
			}
		}
		return false;
	}

	/** Mask secrets at any depth (by the field's name, and any value that looks like a payment card number). */
	public static function mask( $data ) {
		if ( ! is_array( $data ) ) {
			if ( ! is_scalar( $data ) ) {
				return '';
			}
			$v = mb_substr( (string) $data, 0, 1000 );
			return self::card_like( $v ) ? '***' : $v;
		}
		$out = array();
		foreach ( $data as $k => $v ) {
			$out[ sanitize_text_field( (string) $k ) ] = self::sensitive( $k ) ? '***' : self::mask( $v );
		}
		return $out;
	}

	/**
	 * Does a value hold a payment card number (13 to 19 digits, spaces or dashes allowed, passing the Luhn check)?
	 *
	 * @param string $v Value.
	 * @return bool
	 */
	public static function card_like( $v ) {
		if ( ! preg_match_all( '/(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/', (string) $v, $m ) ) {
			return false;
		}
		foreach ( $m[0] as $num ) {
			$d   = preg_replace( '/\D/', '', $num );
			$sum = 0;
			$alt = false;
			for ( $i = strlen( $d ) - 1; $i >= 0; $i-- ) {
				$n = (int) $d[ $i ];
				if ( $alt ) {
					$n *= 2;
					if ( $n > 9 ) {
						$n -= 9;
					}
				}
				$sum += $n;
				$alt  = ! $alt;
			}
			if ( 0 === $sum % 10 ) {
				return true;
			}
		}
		return false;
	}

	/** A query string with secret values masked. */
	public static function mask_query( $uri ) {
		return (string) preg_replace_callback(
			'/([?&])([^=&#]+)=([^&#]*)/',
			static function ( $m ) {
				return $m[1] . $m[2] . '=' . ( self::sensitive( urldecode( $m[2] ) ) || self::card_like( urldecode( $m[3] ) ) ? '***' : $m[3] );
			},
			(string) $uri
		);
	}

	/* ------------------------------------------------------------------ notes */

	/**
	 * The notes on an event: Simple History's annotation (imported) first, then ours.
	 *
	 * @param object $row Event.
	 * @return array[] { id, user_id, at (UTC), text }
	 */
	public static function notes( $row ) {
		$ctx = DoctorX_Hardening_Activity::context( $row );
		$out = array();
		if ( isset( $ctx['_annotation'] ) && '' !== (string) $ctx['_annotation'] ) {
			$out[] = array( 'id' => 'sh', 'user_id' => 0, 'at' => '', 'text' => (string) $ctx['_annotation'] );
		}
		foreach ( isset( $ctx['_notes'] ) && is_array( $ctx['_notes'] ) ? $ctx['_notes'] : array() as $n ) {
			if ( is_array( $n ) && isset( $n['text'] ) ) {
				$out[] = $n;
			}
		}
		return $out;
	}

	/**
	 * Add a note to an event, or remove one (its writer or an administrator).
	 *
	 * @param int    $id      Event.
	 * @param string $text    Note ('' with $remove).
	 * @param string $remove  Note id to remove.
	 * @return bool|WP_Error
	 */
	public static function note( $id, $text, $remove = '' ) {
		global $wpdb;
		if ( empty( DoctorX_Hardening_Activity::settings()['notes'] ) ) {
			return new WP_Error( 'notes_off', __( 'Notes are switched off.', 'doctorx-hardening' ) );
		}
		$table = DoctorX_Hardening_Activity::table();
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', $table, (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( ! $row || ! DoctorX_Hardening_Activity::can_read( $row ) ) {
			return new WP_Error( 'note_denied', __( 'You may not add a note to this event.', 'doctorx-hardening' ) );
		}
		$ctx   = DoctorX_Hardening_Activity::context( $row );
		$notes = isset( $ctx['_notes'] ) && is_array( $ctx['_notes'] ) ? $ctx['_notes'] : array();
		$me    = get_current_user_id();
		if ( '' !== (string) $remove ) {
			$kept = array();
			foreach ( $notes as $n ) {
				if ( isset( $n['id'] ) && (string) $n['id'] === (string) $remove ) {
					if ( (int) $n['user_id'] !== $me && ! current_user_can( 'manage_options' ) ) {
						return new WP_Error( 'note_denied', __( 'Only its writer or an administrator may remove a note.', 'doctorx-hardening' ) );
					}
					continue;
				}
				$kept[] = $n;
			}
			$notes = $kept;
		} else {
			$text = trim( DoctorX_Hardening_Activity::clean( sanitize_textarea_field( (string) $text ) ) );
			if ( '' === $text ) {
				return new WP_Error( 'note_empty', __( 'The note is empty.', 'doctorx-hardening' ) );
			}
			$notes[] = array( 'id' => wp_generate_password( 8, false ), 'user_id' => $me, 'at' => gmdate( 'Y-m-d H:i:s' ), 'text' => mb_substr( $text, 0, 2000 ) );
		}
		if ( $notes ) {
			$ctx['_notes'] = array_values( $notes );
		} else {
			unset( $ctx['_notes'] );
		}
		return false !== $wpdb->update( $table, array( 'context' => wp_json_encode( $ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ) ), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	public static function note_post() {
		$id = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0; // The nonce names this event: checked on the next line, before anything is used.
		check_admin_referer( 'drxh_activity_note_' . $id );
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) { // And note() asks whether this person may read this event.
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		$r = self::note( $id, isset( $_POST['note'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['note'] ) ) : '', isset( $_POST['remove'] ) ? sanitize_key( wp_unslash( (string) $_POST['remove'] ) ) : '' );
		if ( is_wp_error( $r ) && 'note_empty' !== $r->get_error_code() ) {
			wp_die( esc_html( $r->get_error_message() ), '', array( 'response' => 403 ) );
		}
		wp_safe_redirect( ( wp_get_referer() ? wp_get_referer() : DoctorX_Hardening_Activity_Admin::url() ) . '#drx-a-' . $id );
		exit;
	}

	/* ------------------------------------------------------------------ entries by hand */

	/**
	 * Add an entry by hand (Simple History's custom entries; Premium: with a date in the past).
	 *
	 * @param string $message What happened.
	 * @param string $level   Level.
	 * @param string $note    More words.
	 * @param string $local   Optional date and time in the website's own time zone (Y-m-d H:i or Y-m-d\TH:i).
	 * @return int|WP_Error Event id.
	 */
	public static function entry( $message, $level = 'info', $note = '', $local = '' ) {
		$message = trim( sanitize_text_field( (string) $message ) );
		if ( '' === $message ) {
			return new WP_Error( 'entry_empty', __( 'Say what happened.', 'doctorx-hardening' ) );
		}
		$level = isset( DoctorX_Hardening_Activity::levels()[ $level ] ) ? $level : 'info';
		$ctx   = array( 'message' => $message, 'note' => sanitize_textarea_field( (string) $note ) );
		$local = trim( str_replace( 'T', ' ', (string) $local ) );
		if ( '' !== $local ) {
			try {
				$d = new DateTimeImmutable( $local, wp_timezone() );
			} catch ( Exception $e ) {
				return new WP_Error( 'entry_date', __( 'That date cannot be read.', 'doctorx-hardening' ) );
			}
			if ( $d->getTimestamp() > time() + 60 ) {
				return new WP_Error( 'entry_date', __( 'An entry cannot be dated in the future.', 'doctorx-hardening' ) );
			}
			$ctx['_backdated'] = 1;
			return DoctorX_Hardening_Activity::log_at( $d->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' ), 'CustomEntryLogger', 'custom_entry_added', $level, $ctx );
		}
		return DoctorX_Hardening_Activity::log( 'CustomEntryLogger', 'custom_entry_added', $level, $ctx );
	}

	public static function entry_post() {
		check_admin_referer( 'drxh_activity_entry' );
		if ( empty( DoctorX_Hardening_Activity::settings()['entries'] ) || ! current_user_can( 'manage_options' ) || ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		$r = self::entry( isset( $_POST['message'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['message'] ) ) : '', isset( $_POST['level'] ) ? sanitize_key( wp_unslash( (string) $_POST['level'] ) ) : 'info', isset( $_POST['note'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['note'] ) ) : '', isset( $_POST['when'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['when'] ) ) : '' );
		if ( is_wp_error( $r ) ) {
			wp_die( esc_html( $r->get_error_message() ), '', array( 'response' => 400, 'back_link' => true ) );
		}
		wp_safe_redirect( DoctorX_Hardening_Activity_Admin::url() . '#drx-a-' . (int) $r );
		exit;
	}

	/* ------------------------------------------------------------------ backfill */

	/**
	 * Make events from what is already on the site (Simple History's backfill; Premium: no limit, types, dates).
	 * Posts and pages get "created" (and "updated" when changed later), media "created", users "created", each dated
	 * when it happened and marked _backfilled_event. What has an event of that kind already is skipped, so running it
	 * twice makes nothing twice.
	 *
	 * @param array $args types (post types, default every public one plus attachments), users (bool), from / to
	 *                    (Y-m-d), limit (per type, 0 = no limit).
	 * @return array { posts: int, users: int }
	 */
	public static function backfill( array $args = array() ) {
		$types = isset( $args['types'] ) ? array_values( array_filter( array_map( 'sanitize_key', (array) $args['types'] ) ) ) : array_values( array_diff( get_post_types( array( 'public' => true ) ), array() ) );
		$limit = isset( $args['limit'] ) ? max( 0, (int) $args['limit'] ) : 0;
		$from  = isset( $args['from'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $args['from'] ) ? $args['from'] . ' 00:00:00' : '';
		$to    = isset( $args['to'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $args['to'] ) ? $args['to'] . ' 23:59:59' : '';
		$posts = 0;
		$users = 0;
		$more  = false;
		// From a screen, at most 20 seconds a run (what is done is not done again: press it again for the rest).
		$until = defined( 'WP_CLI' ) && WP_CLI ? PHP_INT_MAX : microtime( true ) + (float) apply_filters( 'doctorx_hardening_activity_backfill_seconds', 20 );
		foreach ( $types as $type ) {
			$q = array( 'post_type' => $type, 'post_status' => 'attachment' === $type ? 'inherit' : array( 'publish', 'private', 'draft', 'pending', 'future' ), 'posts_per_page' => $limit > 0 ? $limit : -1, 'orderby' => 'date', 'order' => 'DESC', 'no_found_rows' => true, 'fields' => 'ids' );
			if ( $from || $to ) {
				$q['date_query'] = array( array_filter( array( 'after' => $from, 'before' => $to, 'inclusive' => true, 'column' => 'post_date' ) ) );
			}
			foreach ( get_posts( $q ) as $pid ) {
				if ( microtime( true ) > $until ) {
					$more = true;
					break 2;
				}
				$p = get_post( $pid );
				if ( ! $p ) {
					continue;
				}
				$created = '0000-00-00 00:00:00' !== $p->post_date_gmt ? $p->post_date_gmt : get_gmt_from_date( $p->post_date );
				$author  = get_userdata( (int) $p->post_author );
				$who     = $author ? array( '_initiator' => 'wp_user', '_user_id' => (int) $author->ID, '_user_login' => $author->user_login, '_user_email' => $author->user_email ) : array( '_initiator' => 'other' );
				$base    = $who + array( '_backfilled_event' => 1, '_object_type' => $p->post_type, '_object_id' => (int) $p->ID, '_object_name' => $p->post_title, '_server_remote_addr' => '', 'server_http_user_agent' => '' );
				if ( 'attachment' === $type ) {
					if ( ! self::has_event( 'SimpleMediaLogger', 'attachment_created', $p->ID ) ) {
						$file = get_attached_file( $p->ID );
						DoctorX_Hardening_Activity::log_at( $created, 'SimpleMediaLogger', 'attachment_created', 'info', $base + array( 'post_type' => 'attachment', 'attachment_id' => (int) $p->ID, 'attachment_title' => $p->post_title, 'attachment_filename' => $file ? wp_basename( $file ) : '', 'attachment_mime' => $p->post_mime_type ) );
						++$posts;
					}
					continue;
				}
				if ( ! self::has_event( 'SimplePostLogger', 'post_created', $p->ID ) ) {
					DoctorX_Hardening_Activity::log_at( $created, 'SimplePostLogger', 'post_created', 'info', $base + array( 'post_id' => (int) $p->ID, 'post_type' => $p->post_type, 'post_title' => $p->post_title ) );
					++$posts;
				}
				$modified = '0000-00-00 00:00:00' !== $p->post_modified_gmt ? $p->post_modified_gmt : get_gmt_from_date( $p->post_modified );
				if ( $modified !== $created && strtotime( $modified ) > strtotime( $created ) && ! self::has_event( 'SimplePostLogger', 'post_updated', $p->ID ) ) {
					DoctorX_Hardening_Activity::log_at( $modified, 'SimplePostLogger', 'post_updated', 'info', $base + array( 'post_id' => (int) $p->ID, 'post_type' => $p->post_type, 'post_title' => $p->post_title ) );
					++$posts;
				}
			}
		}
		if ( ! $more && ( ! isset( $args['users'] ) || $args['users'] ) ) {
			$uq = array( 'number' => $limit > 0 ? $limit : -1, 'orderby' => 'registered', 'order' => 'DESC', 'fields' => 'all' );
			if ( $from || $to ) {
				// user_registered is UTC; the dates are the website's own days (as post_date above).
				$uq['date_query'] = array( array_filter( array( 'after' => $from ? get_gmt_from_date( $from ) : '', 'before' => $to ? get_gmt_from_date( $to ) : '', 'inclusive' => true ) ) );
			}
			foreach ( get_users( $uq ) as $u ) {
				if ( self::has_event( 'SimpleUserLogger', 'user_created', $u->ID ) ) {
					continue;
				}
				DoctorX_Hardening_Activity::log_at( $u->user_registered, 'SimpleUserLogger', 'user_created', 'info', array( '_initiator' => 'other', '_backfilled_event' => 1, '_server_remote_addr' => '', 'server_http_user_agent' => '', 'created_user_id' => (int) $u->ID, 'created_user_email' => $u->user_email, 'created_user_login' => $u->user_login, 'created_user_role' => implode( ', ', (array) $u->roles ), '_object_type' => 'user', '_object_id' => (int) $u->ID, '_object_name' => $u->user_login ) );
				++$users;
			}
		}
		DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'backfilled', 'info', array( 'post_events' => $posts, 'user_events' => $users ) );
		return array( 'posts' => $posts, 'users' => $users, 'more' => $more );
	}

	/**
	 * Is there an event of this kind about this object already (backfill makes each one once)?
	 *
	 * @param string $logger Logger.
	 * @param string $key    Message key.
	 * @param int    $id     Object id.
	 * @return bool
	 */
	private static function has_event( $logger, $key, $id ) {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM %i WHERE logger = %s AND message_key = %s AND object_id = %d LIMIT 1', DoctorX_Hardening_Activity::table(), $logger, $key, (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** Remove what backfill made (Simple History's "delete imported data"). @return int */
	public static function backfill_remove() {
		global $wpdb;
		$n = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE context LIKE %s', DoctorX_Hardening_Activity::table(), '%"_backfilled_event":1%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'backfill_removed', 'info', array( 'num_rows' => $n ) );
		return $n;
	}

	public static function backfill_post() {
		if ( ! DoctorX_Hardening_Activity_More::allowed() ) { // Administrators who may see the record (stealth mode too).
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_backfill' );
		if ( ! empty( $_POST['remove'] ) ) {
			$done = array( 'removed' => self::backfill_remove() );
		} else {
			$done = self::backfill(
				array(
					'types' => isset( $_POST['types'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['types'] ) ) : array(), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each item through sanitize_key.
					'users' => ! empty( $_POST['users'] ),
					'from'  => isset( $_POST['from'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['from'] ) ) : '',
					'to'    => isset( $_POST['to'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['to'] ) ) : '',
					'limit' => isset( $_POST['limit'] ) ? absint( $_POST['limit'] ) : 0,
				)
			);
		}
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'backfilled', $done, 10 * MINUTE_IN_SECONDS );
		wp_safe_redirect( DoctorX_Hardening_Activity_More::url() . '#drx-m-backfill' );
		exit;
	}

	/** admin-ajax: how many events the person may read are newer than since_id (the record's "new events" notice). */
	public static function ajax_has_updates() {
		check_ajax_referer( 'drxh_activity_has_updates' );
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			wp_send_json_error( null, 403 );
		}
		$res = DoctorX_Hardening_Activity::query( array( 'after_id' => isset( $_GET['since_id'] ) ? absint( $_GET['since_id'] ) : 0, 'per_page' => 1 ) );
		wp_send_json( array( 'new_events' => (int) $res['total'] ) );
	}

	/* ------------------------------------------------------------------ the record screen's extras */

	/** @return int The newest event the person had seen (since-your-last-visit). */
	public static function seen_id() {
		return (int) get_user_meta( get_current_user_id(), self::SEEN_META, true );
	}

	/**
	 * What shows above the list: the notices, the "where is this address" box, the form for an entry by hand, the
	 * "alert me" button, the failed-emails box.
	 *
	 * @param array $f   Filters.
	 * @param array $res The query's result.
	 */
	public static function before_list( array $f, array $res ) {
		global $wpdb;
		$s     = DoctorX_Hardening_Activity::settings();
		$table = DoctorX_Hardening_Activity::table();
		if ( ! empty( $s['purge_notice'] ) && (int) $s['keep_days'] > 0 ) {
			$oldest = $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(last_at) FROM %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$cut    = time() - ( (int) $s['keep_days'] - 3 ) * DAY_IN_SECONDS;
			if ( $oldest && strtotime( $oldest . ' UTC' ) < $cut ) {
				/* translators: %d: days */
				echo '<div class="notice notice-info inline" id="drx-a-purge-notice"><p>' . esc_html( sprintf( __( 'Events older than %d days are removed once a day, and the oldest ones here will go within three days. To keep them, download them first (CSV or JSON, below).', 'doctorx-hardening' ), (int) $s['keep_days'] ) ) . '</p></div>';
			}
		}
		if ( ! empty( $s['since_visit'] ) ) {
			$seen = self::seen_id();
			$new  = $seen ? DoctorX_Hardening_Activity::query( array( 'after_id' => $seen, 'per_page' => 1 ) ) : array( 'total' => 0 );
			echo '<div class="notice notice-info inline" id="drx-a-since"' . ( $new['total'] ? '' : ' hidden' ) . '><p>';
			/* translators: %s: number of events */
			echo '<span id="drx-a-since-n">' . esc_html( sprintf( _n( '%s event since your last visit (marked).', '%s events since your last visit (marked).', (int) $new['total'], 'doctorx-hardening' ), number_format_i18n( (int) $new['total'] ) ) ) . '</span> <a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url() ) . '" id="drx-a-since-show" hidden>' . esc_html__( 'Show the new events', 'doctorx-hardening' ) . '</a></p></div>';
			$top = $res['rows'] ? (int) max( wp_list_pluck( $res['rows'], 'id' ) ) : 0;
			$url = add_query_arg( array( 'action' => 'drxh_activity_has_updates', '_ajax_nonce' => wp_create_nonce( 'drxh_activity_has_updates' ) ), admin_url( 'admin-ajax.php' ) );
			// Asks every 30 seconds whether newer events were recorded (Simple History's "new events" notice).
			wp_enqueue_script( 'drxh-activity-since', plugins_url( 'assets/activity-since.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), DOCTORX_HARDENING_VERSION, true );
			wp_add_inline_script( 'drxh-activity-since', 'window.drxhActivitySince = ' . wp_json_encode( array( 'url' => esc_url_raw( $url ), 'top' => (int) $top, 'said' => __( 'New events since this page was opened:', 'doctorx-hardening' ) ) ) . ';', 'before' );
			if ( $top > $seen && 1 === (int) $f['page'] ) {
				update_user_meta( get_current_user_id(), self::SEEN_META, $top );
			}
		}
		if ( ! empty( $_GET['ipinfo'] ) && '' !== (string) $s['geo'] && DoctorX_Hardening_Activity::can_see_ips() && isset( $_GET['_wpnonce'] ) && wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ) ), 'drxh_activity_ipinfo' ) ) {
			$ip = sanitize_text_field( wp_unslash( (string) $_GET['ipinfo'] ) );
			$g  = DoctorX_Hardening_Activity_Geo::lookup( $ip, true );
			echo '<div class="notice notice-info inline" id="drx-a-ipinfo"><p><strong>' . esc_html( $ip ) . '</strong></p><table class="drx-a-ctx">';
			$any = false;
			foreach ( array( 'hostname' => __( 'Host name', 'doctorx-hardening' ), 'org' => __( 'Network', 'doctorx-hardening' ), 'city' => __( 'City', 'doctorx-hardening' ), 'region' => __( 'Region', 'doctorx-hardening' ), 'country' => __( 'Country', 'doctorx-hardening' ), 'source' => __( 'Looked up in', 'doctorx-hardening' ) ) as $k => $label ) {
				if ( ! empty( $g[ $k ] ) ) {
					$any = true;
					echo '<tr><td>' . esc_html( $label ) . '</td><td>' . esc_html( (string) $g[ $k ] ) . '</td></tr>';
				}
			}
			if ( isset( $g['lat'], $g['lon'] ) && null !== $g['lat'] ) {
				echo '<tr><td>' . esc_html__( 'Map', 'doctorx-hardening' ) . '</td><td><a href="' . esc_url( 'https://www.openstreetmap.org/?mlat=' . rawurlencode( (string) $g['lat'] ) . '&mlon=' . rawurlencode( (string) $g['lon'] ) . '#map=9/' . rawurlencode( (string) $g['lat'] ) . '/' . rawurlencode( (string) $g['lon'] ) ) . '" rel="noopener noreferrer" target="_blank">' . esc_html( round( (float) $g['lat'], 3 ) . ', ' . round( (float) $g['lon'], 3 ) ) . '</a></td></tr>';
			}
			if ( ! $any ) {
				echo '<tr><td colspan="2">' . esc_html( 'ipinfo' === $s['geo'] && ! DoctorX_Hardening_Activity_Forward::may_send() ? DoctorX_Hardening_Activity_Forward::off_text() : __( 'Nothing is known about this address.', 'doctorx-hardening' ) ) . '</td></tr>';
			}
			echo '</table><p><a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'ip' => $ip ) ) ) . '">' . esc_html__( 'Every event from this address', 'doctorx-hardening' ) . '</a>';
			if ( false !== strpos( $ip, '.' ) ) {
				echo ' &middot; <a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'subnet' => preg_replace( '/\.\d+$/', '.0', $ip ) . '/24' ) ) ) . '">' . esc_html__( 'and from its /24 range', 'doctorx-hardening' ) . '</a>';
			}
			echo '</p></div>';
		}
		if ( ! empty( $s['entries'] ) && current_user_can( 'manage_options' ) ) {
			echo '<details id="drx-a-entry"><summary class="button">' . esc_html__( 'Add an entry by hand', 'doctorx-hardening' ) . '</summary><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="drx-a-filters"><input type="hidden" name="action" value="drxh_activity_entry">';
			wp_nonce_field( 'drxh_activity_entry' );
			echo '<label>' . esc_html__( 'What happened', 'doctorx-hardening' ) . '<input type="text" name="message" required size="40"></label>';
			echo '<label>' . esc_html__( 'Level', 'doctorx-hardening' ) . '<select name="level">';
			foreach ( DoctorX_Hardening_Activity::levels() as $k => $v ) {
				echo '<option value="' . esc_attr( $k ) . '"' . selected( 'info', $k, false ) . '>' . esc_html( $v ) . '</option>';
			}
			echo '</select></label><label>' . esc_html__( 'When (leave empty for now)', 'doctorx-hardening' ) . '<input type="datetime-local" name="when"></label>';
			echo '<label>' . esc_html__( 'More words', 'doctorx-hardening' ) . '<textarea name="note" rows="1" cols="30"></textarea></label><button class="button button-primary">' . esc_html__( 'Add', 'doctorx-hardening' ) . '</button></form></details>';
		}
		if ( ! empty( $s['alerts'] ) && current_user_can( 'manage_options' ) ) {
			$q = array_intersect_key( $f, array_flip( array( 'logger', 'message_key', 'level', 'initiator', 'search', 'user', 'object_id' ) ) );
			if ( $q ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-a-alert-search"><input type="hidden" name="action" value="drxh_activity_more">';
				wp_nonce_field( 'drxh_activity_more' );
				echo '<input type="hidden" name="do" value="rule_from_search">';
				foreach ( $q as $k => $v ) {
					echo '<input type="hidden" name="q[' . esc_attr( $k ) . ']" value="' . esc_attr( (string) $v ) . '">';
				}
				echo '<p><button class="button">' . esc_html__( 'Alert me about events like these', 'doctorx-hardening' ) . '</button></p></form>';
			}
		}
		if ( ! empty( $s['richer'] ) && current_user_can( 'manage_options' ) ) {
			$fails = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(SUM(count),0) FROM %i WHERE logger = 'MailFailureLogger' AND last_at >= %s", $table, gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $fails > 0 ) {
				/* translators: %s: number */
				echo '<div class="notice notice-warning inline" id="drx-a-mailfail"><p>' . esc_html( sprintf( _n( '%s email could not be sent in the last 7 days.', '%s emails could not be sent in the last 7 days.', $fails, 'doctorx-hardening' ), number_format_i18n( $fails ) ) ) . ' <a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'logger' => 'MailFailureLogger' ) ) ) . '">' . esc_html__( 'Show them', 'doctorx-hardening' ) . '</a></p></div>';
			}
		}
	}

	/**
	 * The richer screen's filters: date presets, message type, address range, leave out words / kinds / levels.
	 *
	 * @param array $f Filters.
	 */
	public static function extra_filters( array $f ) {
		$presets = array( '' => __( 'Any time', 'doctorx-hardening' ), '1' => __( 'Today', 'doctorx-hardening' ), '7' => __( 'Last 7 days', 'doctorx-hardening' ), '14' => __( 'Last 14 days', 'doctorx-hardening' ), '30' => __( 'Last 30 days', 'doctorx-hardening' ), '60' => __( 'Last 60 days', 'doctorx-hardening' ) );
		echo '<label>' . esc_html__( 'Dates', 'doctorx-hardening' ) . '<select name="preset">';
		foreach ( $presets as $k => $v ) {
			echo '<option value="' . esc_attr( (string) $k ) . '"' . selected( isset( $f['preset'] ) ? (string) $f['preset'] : '', (string) $k, false ) . '>' . esc_html( $v ) . '</option>';
		}
		echo '</select></label>';
		$types = array();
		foreach ( DoctorX_Hardening_Activity::catalogue() as $logger => $c ) {
			if ( isset( $f['logger'] ) && $f['logger'] === $logger ) {
				$types = isset( $c['messages'] ) ? (array) $c['messages'] : array();
			}
		}
		if ( $types ) {
			echo '<label>' . esc_html__( 'Message type', 'doctorx-hardening' ) . '<select name="message_key"><option value="">' . esc_html__( 'All', 'doctorx-hardening' ) . '</option>';
			foreach ( $types as $k => $v ) {
				echo '<option value="' . esc_attr( $k ) . '"' . selected( isset( $f['message_key'] ) ? $f['message_key'] : '', $k, false ) . '>' . esc_html( wp_html_excerpt( $v, 60, '…' ) ) . '</option>';
			}
			echo '</select></label>';
		}
		if ( DoctorX_Hardening_Activity::can_see_ips() ) {
			echo '<label>' . esc_html__( 'Address range', 'doctorx-hardening' ) . '<input type="text" name="subnet" size="16" placeholder="203.0.113.0/24" value="' . esc_attr( isset( $f['subnet'] ) ? $f['subnet'] : '' ) . '"></label>';
		}
		echo '<label>' . esc_html__( 'Leave out words', 'doctorx-hardening' ) . '<input type="text" name="exclude_search" size="12" value="' . esc_attr( isset( $f['exclude_search'] ) ? $f['exclude_search'] : '' ) . '"></label>';
		echo '<label>' . esc_html__( 'Leave out level', 'doctorx-hardening' ) . '<select name="exclude_level"><option value="">' . esc_html__( 'None', 'doctorx-hardening' ) . '</option>';
		foreach ( DoctorX_Hardening_Activity::levels() as $k => $v ) {
			echo '<option value="' . esc_attr( $k ) . '"' . selected( isset( $f['exclude_level'] ) ? $f['exclude_level'] : '', $k, false ) . '>' . esc_html( $v ) . '</option>';
		}
		echo '</select></label>';
		echo '<label>' . esc_html__( 'Leave out done by', 'doctorx-hardening' ) . '<select name="exclude_initiator"><option value="">' . esc_html__( 'None', 'doctorx-hardening' ) . '</option>';
		foreach ( DoctorX_Hardening_Activity::initiators() as $k => $v ) {
			echo '<option value="' . esc_attr( $k ) . '"' . selected( isset( $f['exclude_initiator'] ) ? $f['exclude_initiator'] : '', $k, false ) . '>' . esc_html( $v ) . '</option>';
		}
		echo '</select></label>';
	}

	/**
	 * "5 minutes ago".
	 *
	 * @param string $utc Y-m-d H:i:s.
	 * @return string
	 */
	public static function ago( $utc ) {
		$ts = strtotime( (string) $utc . ' UTC' );
		/* translators: %s: a span of time such as "5 mins" */
		return $ts ? sprintf( __( '%s ago', 'doctorx-hardening' ), human_time_diff( $ts, time() ) ) : '';
	}

	/**
	 * What changed, as a before / after table: Simple History's *_prev_* / *_new_* detail pairs (post_prev_post_title
	 * and post_new_post_title, user_prev_*, term_prev_*, acf_prev_*, and so on), plus old/new pairs of settings.
	 *
	 * @param object $row Event.
	 * @return array[] { what, before, after }
	 */
	public static function changes( $row ) {
		$ctx = DoctorX_Hardening_Activity::context( $row );
		$out = array();
		foreach ( $ctx as $k => $v ) {
			if ( ! preg_match( '/^(.*?)_?prev_(.+)$/', (string) $k, $m ) ) {
				continue;
			}
			foreach ( array( $m[1] . '_new_' . $m[2], $m[1] . 'new_' . $m[2], 'new_' . $m[2] ) as $nk ) {
				if ( array_key_exists( $nk, $ctx ) ) {
					$out[] = array( 'what' => $m[2], 'before' => is_scalar( $v ) ? (string) $v : (string) wp_json_encode( $v ), 'after' => is_scalar( $ctx[ $nk ] ) ? (string) $ctx[ $nk ] : (string) wp_json_encode( $ctx[ $nk ] ) );
					break;
				}
			}
		}
		foreach ( array( 'old_value' => 'new_value', 'old_role' => 'new_role', 'prev_version' => 'new_version', 'plugin_prev_version' => 'plugin_version', 'theme_prev_version' => 'theme_version' ) as $a => $b ) {
			if ( isset( $ctx[ $a ], $ctx[ $b ] ) && is_scalar( $ctx[ $a ] ) && is_scalar( $ctx[ $b ] ) ) {
				$out[] = array( 'what' => preg_replace( '/^(old_|prev_|plugin_prev_|theme_prev_)/', '', $a ), 'before' => (string) $ctx[ $a ], 'after' => (string) $ctx[ $b ] );
			}
		}
		if ( isset( $ctx['changes'] ) && is_array( $ctx['changes'] ) ) {
			foreach ( $ctx['changes'] as $k => $c ) {
				if ( is_array( $c ) && array_key_exists( 'old', $c ) && array_key_exists( 'new', $c ) ) {
					$out[] = array( 'what' => (string) $k, 'before' => is_scalar( $c['old'] ) ? (string) $c['old'] : (string) wp_json_encode( $c['old'] ), 'after' => is_scalar( $c['new'] ) ? (string) $c['new'] : (string) wp_json_encode( $c['new'] ) );
				}
			}
		}
		return $out;
	}

	/**
	 * The richer screen's additions to an event: what changed, an image preview, the person's card; notes.
	 *
	 * @param object $row Event.
	 */
	public static function row_extras( $row ) {
		$s = DoctorX_Hardening_Activity::settings();
		if ( ! empty( $s['richer'] ) ) {
			$ch = self::changes( $row );
			if ( $ch ) {
				echo '<table class="drx-a-ctx drx-a-changes"><thead><tr><th>' . esc_html__( 'Changed', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'Before', 'doctorx-hardening' ) . '</th><th>' . esc_html__( 'After', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
				foreach ( array_slice( $ch, 0, 30 ) as $c ) {
					echo '<tr><td>' . esc_html( $c['what'] ) . '</td><td><del>' . esc_html( mb_substr( $c['before'], 0, 500 ) ) . '</del></td><td><ins>' . esc_html( mb_substr( $c['after'], 0, 500 ) ) . '</ins></td></tr>';
				}
				echo '</tbody></table>';
			}
			if ( 'SimpleMediaLogger' === $row->logger && $row->object_id && wp_attachment_is_image( (int) $row->object_id ) ) {
				$img = wp_get_attachment_image( (int) $row->object_id, array( 80, 80 ), true, array( 'class' => 'drx-a-thumb', 'loading' => 'lazy' ) );
				if ( $img ) {
					echo '<div>' . $img . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput -- built by WordPress.
				}
			}
			if ( $row->user_id || in_array( $row->initiator, array( 'wp', 'wp_cli', 'web_user', 'other' ), true ) ) {
				self::card( $row );
			}
		}
		if ( ! empty( $s['notes'] ) || self::notes( $row ) ) {
			$notes = self::notes( $row );
			echo '<div class="drx-a-notes">';
			foreach ( $notes as $n ) {
				$u = ! empty( $n['user_id'] ) ? get_userdata( (int) $n['user_id'] ) : false;
				echo '<p class="drx-a-note"><strong>' . esc_html( $u ? $u->display_name : ( 'sh' === $n['id'] ? __( 'Note (Simple History)', 'doctorx-hardening' ) : __( 'Note', 'doctorx-hardening' ) ) ) . '</strong>' . ( '' !== (string) $n['at'] ? ' <small>' . esc_html( DoctorX_Hardening_Activity::when( $n['at'] ) ) . '</small>' : '' ) . ': ' . esc_html( $n['text'] );
				if ( ! empty( $s['notes'] ) && 'sh' !== $n['id'] && ( (int) $n['user_id'] === get_current_user_id() || current_user_can( 'manage_options' ) ) ) {
					echo ' <form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline"><input type="hidden" name="action" value="drxh_activity_note"><input type="hidden" name="id" value="' . (int) $row->id . '"><input type="hidden" name="remove" value="' . esc_attr( (string) $n['id'] ) . '">';
					wp_nonce_field( 'drxh_activity_note_' . (int) $row->id );
					echo '<button class="button-link">' . esc_html__( 'Remove', 'doctorx-hardening' ) . '</button></form>';
				}
				echo '</p>';
			}
			if ( ! empty( $s['notes'] ) ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="drx-a-note-form"><input type="hidden" name="action" value="drxh_activity_note"><input type="hidden" name="id" value="' . (int) $row->id . '">';
				wp_nonce_field( 'drxh_activity_note_' . (int) $row->id );
				echo '<label class="screen-reader-text" for="drx-a-note-' . (int) $row->id . '">' . esc_html__( 'Note', 'doctorx-hardening' ) . '</label><input type="text" id="drx-a-note-' . (int) $row->id . '" name="note" size="30" placeholder="' . esc_attr__( 'Add a note', 'doctorx-hardening' ) . '"> <button class="button button-small">' . esc_html__( 'Save note', 'doctorx-hardening' ) . '</button></form>';
			}
			echo '</div>';
		}
	}

	/**
	 * Facts about the person (or the initiator) behind an event: Simple History's user card, with Premium's fields.
	 *
	 * @param int $user_id User (0 = none).
	 * @return array
	 */
	public static function card_data( $user_id ) {
		global $wpdb;
		$table = DoctorX_Hardening_Activity::table();
		$out   = array();
		$u     = $user_id ? get_userdata( (int) $user_id ) : false;
		if ( ! $u ) {
			return $out;
		}
		$roles = array();
		foreach ( (array) $u->roles as $r ) {
			$roles[] = translate_user_role( isset( wp_roles()->role_names[ $r ] ) ? wp_roles()->role_names[ $r ] : $r );
		}
		$tz    = wp_timezone();
		$today = ( new DateTimeImmutable( 'today', $tz ) )->setTimezone( new DateTimeZone( 'UTC' ) )->format( 'Y-m-d H:i:s' );
		$week  = gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$login = $wpdb->get_row( $wpdb->prepare( "SELECT last_at, ip, ua FROM %i WHERE user_id = %d AND message_key = 'user_logged_in' ORDER BY last_at DESC, id DESC LIMIT 1", $table, $u->ID ) );
		$last  = $wpdb->get_row( $wpdb->prepare( 'SELECT last_at, ip, ua FROM %i WHERE user_id = %d ORDER BY last_at DESC, id DESC LIMIT 1', $table, $u->ID ) );
		$cnt   = $wpdb->get_row( $wpdb->prepare( 'SELECT SUM(last_at >= %s) today, SUM(last_at >= %s) week, COUNT(*) total FROM %i WHERE user_id = %d', $today, $week, $table, $u->ID ) );
		// phpcs:enable
		$out[ __( 'Name', 'doctorx-hardening' ) ]           = $u->display_name . ' (' . $u->user_login . ')';
		$out[ __( 'Email', 'doctorx-hardening' ) ]          = $u->user_email;
		$out[ __( 'Role', 'doctorx-hardening' ) ]           = implode( ', ', $roles );
		$out[ __( 'Last sign-in', 'doctorx-hardening' ) ]   = $login ? DoctorX_Hardening_Activity::when( $login->last_at ) : '—';
		$out[ __( 'Last activity', 'doctorx-hardening' ) ]  = $last ? DoctorX_Hardening_Activity::when( $last->last_at ) : '—';
		if ( DoctorX_Hardening_Activity::can_see_ips() ) {
			$out[ __( 'Last address', 'doctorx-hardening' ) ] = $last && '' !== (string) $last->ip ? $last->ip : '—';
		}
		$out[ __( 'Browser', 'doctorx-hardening' ) ]        = $last && '' !== (string) $last->ua ? $last->ua : '—';
		/* translators: 1: today, 2: this week, 3: in all */
		$out[ __( 'Events', 'doctorx-hardening' ) ]         = sprintf( __( '%1$s today, %2$s in the last 7 days, %3$s in all', 'doctorx-hardening' ), number_format_i18n( (int) ( $cnt ? $cnt->today : 0 ) ), number_format_i18n( (int) ( $cnt ? $cnt->week : 0 ) ), number_format_i18n( (int) ( $cnt ? $cnt->total : 0 ) ) );
		return $out;
	}

	/** The card in an event's line. */
	private static function card( $row ) {
		if ( $row->user_id && current_user_can( 'list_users' ) ) {
			$data = self::card_data( (int) $row->user_id );
			if ( ! $data ) {
				return;
			}
			echo '<details class="drx-a-card"><summary>' . esc_html__( 'About this person', 'doctorx-hardening' ) . '</summary><table class="drx-a-ctx">';
			foreach ( $data as $k => $v ) {
				echo '<tr><td>' . esc_html( $k ) . '</td><td>' . esc_html( $v ) . '</td></tr>';
			}
			echo '</table><a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'user' => (string) (int) $row->user_id ) ) ) . '">' . esc_html__( 'Every event of this person', 'doctorx-hardening' ) . '</a></details>';
		} elseif ( ! $row->user_id ) {
			$about = array(
				'wp'       => __( 'WordPress itself: a scheduled job or an automatic update, with nobody signed in.', 'doctorx-hardening' ),
				'wp_cli'   => __( 'WP-CLI: a command typed on the server.', 'doctorx-hardening' ),
				'web_user' => __( 'A visitor who was not signed in.', 'doctorx-hardening' ),
				'other'    => __( 'Something else (a plugin or a request with nobody signed in).', 'doctorx-hardening' ),
			);
			if ( isset( $about[ $row->initiator ] ) ) {
				echo '<details class="drx-a-card"><summary>' . esc_html__( 'About who did it', 'doctorx-hardening' ) . '</summary><p>' . esc_html( $about[ $row->initiator ] ) . ' <a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'initiator' => $row->initiator ) ) ) . '">' . esc_html__( 'Every event like that', 'doctorx-hardening' ) . '</a></p></details>';
			}
		}
	}

	/* ------------------------------------------------------------------ command palette, editor panel, column, admin bar */

	public static function palette() {
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) || ! wp_script_is( 'wp-commands', 'registered' ) ) {
			return;
		}
		$post = isset( $GLOBALS['post'] ) && $GLOBALS['post'] instanceof WP_Post ? $GLOBALS['post'] : null;
		$cmds = array(
			array( 'name' => 'drxh/activity', 'label' => __( 'Activity record', 'doctorx-hardening' ), 'url' => DoctorX_Hardening_Activity_Admin::url() ),
			array( 'name' => 'drxh/activity-insights', 'label' => __( 'Activity record: history insights', 'doctorx-hardening' ), 'url' => DoctorX_Hardening_Activity_Insights::url() ),
		);
		if ( $post ) {
			$cmds[] = array( 'name' => 'drxh/activity-post', 'label' => __( 'Activity record of this post', 'doctorx-hardening' ), 'url' => DoctorX_Hardening_Activity_Admin::url( array( 'object_id' => (int) $post->ID ) ) );
		}
		wp_enqueue_script( 'wp-commands' );
		wp_add_inline_script( 'wp-commands', '(function(){var c=' . wp_json_encode( $cmds ) . ';if(!window.wp||!wp.data||!wp.data.dispatch("core/commands"))return;c.forEach(function(x){wp.data.dispatch("core/commands").registerCommand({name:x.name,label:x.label,icon:"backup",callback:function(){document.location.href=x.url;}});});})();' );
	}

	public static function post_panel() {
		$s    = DoctorX_Hardening_Activity::settings();
		$post = get_post();
		if ( ! $post || ! in_array( $post->post_type, (array) $s['post_panel'], true ) || ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			return;
		}
		wp_register_script( 'drxh-activity-panel', plugins_url( 'assets/activity-panel.js', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array( 'wp-plugins', 'wp-element', 'wp-api-fetch', 'wp-i18n', 'wp-data' ), DOCTORX_HARDENING_VERSION, true );
		wp_localize_script(
			'drxh-activity-panel',
			'drxhActivityPanel',
			array(
				'post'  => (int) $post->ID,
				'title' => __( 'Activity', 'doctorx-hardening' ),
				'none'  => __( 'Nothing recorded for this yet.', 'doctorx-hardening' ),
				'all'   => __( 'Every event of this post', 'doctorx-hardening' ),
				'url'   => DoctorX_Hardening_Activity_Admin::url( array( 'object_id' => (int) $post->ID ) ),
			)
		);
		wp_enqueue_script( 'drxh-activity-panel' );
	}

	public static function columns() {
		foreach ( array( 'post', 'page' ) as $type ) {
			add_filter( 'manage_' . $type . '_posts_columns', array( __CLASS__, 'column_head' ) );
			add_action( 'manage_' . $type . '_posts_custom_column', array( __CLASS__, 'column_cell' ), 10, 2 );
		}
	}

	public static function column_head( $cols ) {
		if ( current_user_can( DoctorX_Hardening_Activity::view_cap() ) ) {
			$cols['drxh_activity'] = __( 'History', 'doctorx-hardening' );
		}
		return $cols;
	}

	public static function column_cell( $col, $post_id ) {
		global $wpdb;
		if ( 'drxh_activity' !== $col ) {
			return;
		}
		$last = $wpdb->get_row( $wpdb->prepare( "SELECT last_at, user_login, initiator, user_id FROM %i WHERE object_id = %d AND logger = 'SimplePostLogger' ORDER BY last_at DESC, id DESC LIMIT 1", DoctorX_Hardening_Activity::table(), (int) $post_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( ! $last ) {
			echo '—';
			return;
		}
		echo '<a href="' . esc_url( DoctorX_Hardening_Activity_Admin::url( array( 'object_id' => (int) $post_id ) ) ) . '">' . esc_html( self::ago( $last->last_at ) ) . '</a>';
		if ( '' !== (string) $last->user_login ) {
			echo '<br><small>' . esc_html( $last->user_login ) . '</small>';
		}
	}

	/**
	 * Admin bar: "Events for this page". On the front of the site it is a link only (no query).
	 *
	 * @param WP_Admin_Bar $bar Bar.
	 */
	public static function this_page( $bar ) {
		if ( ! current_user_can( DoctorX_Hardening_Activity::view_cap() ) || ! $bar->get_node( 'drxh-activity' ) ) {
			return;
		}
		$id = 0;
		if ( is_admin() ) {
			$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
			if ( $screen && 'post' === $screen->base && isset( $GLOBALS['post'] ) && $GLOBALS['post'] instanceof WP_Post ) {
				$id = (int) $GLOBALS['post']->ID;
			}
		} elseif ( is_singular() ) {
			$id = (int) get_queried_object_id();
		}
		if ( $id ) {
			$bar->add_node( array( 'id' => 'drxh-activity-this', 'parent' => 'drxh-activity', 'title' => __( 'Events for this page', 'doctorx-hardening' ), 'href' => DoctorX_Hardening_Activity_Admin::url( array( 'object_id' => $id ) ) ) );
		}
	}

	/** Multisite: the record of each of my sites in My Sites. */
	public static function network_bar( $bar ) {
		if ( ! is_user_logged_in() || empty( $bar->user->blogs ) ) {
			return;
		}
		foreach ( (array) $bar->user->blogs as $blog ) {
			$node = 'blog-' . (int) $blog->userblog_id;
			if ( $bar->get_node( $node ) ) {
				$bar->add_node( array( 'parent' => $node, 'id' => $node . '-drxh-activity', 'title' => __( 'Activity record', 'doctorx-hardening' ), 'href' => get_admin_url( (int) $blog->userblog_id, 'admin.php?page=' . DoctorX_Hardening_Activity_Admin::SLUG ) ) );
			}
		}
	}

	/* ------------------------------------------------------------------ Abilities API (WordPress 6.9) */

	public static function ability_category() {
		if ( function_exists( 'wp_register_ability_category' ) ) {
			wp_register_ability_category( 'doctorx-activity', array( 'label' => __( 'Activity record', 'doctorx-hardening' ), 'description' => __( 'Who did what on this website.', 'doctorx-hardening' ) ) );
		}
	}

	public static function abilities() {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}
		$perm = static function () {
			return current_user_can( DoctorX_Hardening_Activity::view_cap() );
		};
		wp_register_ability(
			'doctorx-activity/get-events',
			array(
				'label'               => __( 'Get activity events', 'doctorx-hardening' ),
				'description'         => __( 'The newest events of the activity record, with optional filters (search, kind, level, user, dates).', 'doctorx-hardening' ),
				'category'            => 'doctorx-activity',
				'input_schema'        => array(
					'type'       => 'object',
					'properties' => array(
						'search'   => array( 'type' => 'string' ),
						'logger'   => array( 'type' => 'string' ),
						'level'    => array( 'type' => 'string' ),
						'user'     => array( 'type' => 'string' ),
						'from'     => array( 'type' => 'string', 'format' => 'date' ),
						'to'       => array( 'type' => 'string', 'format' => 'date' ),
						'per_page' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => 100, 'default' => 20 ),
					),
				),
				'output_schema'       => array( 'type' => 'array', 'items' => array( 'type' => 'object' ) ),
				'execute_callback'    => static function ( $in ) {
					$in   = is_array( $in ) ? $in : array();
					$args = array( 'per_page' => isset( $in['per_page'] ) ? max( 1, min( 100, (int) $in['per_page'] ) ) : 20 );
					foreach ( array( 'search', 'logger', 'level', 'user', 'from', 'to' ) as $k ) {
						if ( isset( $in[ $k ] ) && is_string( $in[ $k ] ) ) {
							$args[ $k ] = sanitize_text_field( $in[ $k ] );
						}
					}
					return DoctorX_Hardening_Activity_Tools::plain_rows( DoctorX_Hardening_Activity::query( $args )['rows'] );
				},
				'permission_callback' => $perm,
				'meta'                => array( 'annotations' => array( 'readonly' => true ), 'show_in_rest' => true ),
			)
		);
		wp_register_ability(
			'doctorx-activity/get-stats',
			array(
				'label'               => __( 'Get activity statistics', 'doctorx-hardening' ),
				'description'         => __( 'Numbers of the activity record for a period: events, people, sign-ins and failed sign-ins, kinds.', 'doctorx-hardening' ),
				'category'            => 'doctorx-activity',
				'input_schema'        => array( 'type' => 'object', 'properties' => array( 'range' => array( 'type' => 'string', 'enum' => array_keys( DoctorX_Hardening_Activity_Insights::ranges() ), 'default' => '30' ) ) ),
				'output_schema'       => array( 'type' => 'object' ),
				'execute_callback'    => static function ( $in ) {
					return DoctorX_Hardening_Activity_Tools::stats( is_array( $in ) && isset( $in['range'] ) ? (string) $in['range'] : '30' );
				},
				'permission_callback' => $perm,
				'meta'                => array( 'annotations' => array( 'readonly' => true ), 'show_in_rest' => true ),
			)
		);
	}

	/**
	 * Events as plain arrays (REST, abilities, WP-CLI): addresses only for those who may see them.
	 *
	 * @param object[] $rows Rows.
	 * @return array[]
	 */
	public static function plain_rows( array $rows ) {
		$ips = DoctorX_Hardening_Activity::can_see_ips();
		$out = array();
		foreach ( $rows as $r ) {
			$ctx   = DoctorX_Hardening_Activity::context( $r );
			$out[] = array(
				'id'          => (int) $r->id,
				'date_gmt'    => $r->created_at,
				'last_gmt'    => $r->last_at,
				'logger'      => $r->logger,
				'level'       => $r->level,
				'message_key' => $r->message_key,
				'message'     => DoctorX_Hardening_Activity::text( $r ),
				'initiator'   => $r->initiator,
				'who'         => DoctorX_Hardening_Activity::who( $r ),
				'user_id'     => (int) $r->user_id,
				'count'       => (int) $r->count,
				'ip'          => $ips ? $r->ip : null,
				'via'         => $r->via,
				'sticky'      => (bool) $r->sticky,
				'notes'       => self::notes( $r ),
				'context'     => $ips ? $ctx : DoctorX_Hardening_Activity::without_ips( $ctx ),
			);
		}
		return $out;
	}

	/**
	 * The numbers of History insights for a period (REST /activity/stats, abilities, WP-CLI).
	 *
	 * @param string $range A key of DoctorX_Hardening_Activity_Insights::ranges().
	 * @return array
	 */
	public static function stats( $range ) {
		$d     = DoctorX_Hardening_Activity_Insights::data( $range );
		$kinds = array();
		foreach ( $d['kinds'] as $k ) {
			$kinds[ $k->logger ] = (int) $k->n;
		}
		$top = array();
		foreach ( $d['top'] as $t ) {
			$top[] = array( 'user_id' => (int) $t->user_id, 'login' => (string) $t->login, 'events' => (int) $t->n );
		}
		return array(
			'range'    => $d['range'],
			'total'    => (int) $d['total'],
			'people'   => (int) $d['people'],
			'today'    => (int) $d['quick'][1],
			'week'     => (int) $d['quick'][7],
			'month'    => (int) $d['quick'][30],
			'signins'  => $d['signins'],
			'xmlrpc'   => (int) $d['xmlrpc'],
			'kinds'    => $kinds,
			'top'      => $top,
			'daily'    => $d['daily'],
			'hours'    => isset( $d['hours'] ) ? $d['hours'] : array(),
			'weekdays' => isset( $d['weekdays'] ) ? $d['weekdays'] : array(),
			'boxes'    => $d['boxes'],
		);
	}

	/* ------------------------------------------------------------------ REST: one event, new since, stats, user card, search options, notes, entries */

	/**
	 * REST sanitize_callback: a list of short texts, each sanitized.
	 *
	 * @param mixed $v The list sent.
	 * @return string[]
	 */
	public static function rest_text_list( $v ) {
		return array_values( array_map( 'sanitize_text_field', array_map( 'strval', array_filter( (array) $v, 'is_scalar' ) ) ) );
	}

	public static function rest() {
		$ns   = 'doctorx-hardening/v1';
		$s    = DoctorX_Hardening_Activity::settings();
		$more = ! empty( $s['rest_more'] );
		$view = static function () {
			return current_user_can( DoctorX_Hardening_Activity::view_cap() );
		};
		if ( $more ) {
			register_rest_route(
				$ns,
				'/activity/has-updates',
				array(
					'methods'             => 'GET',
					'permission_callback' => $view,
					'args'                => array( 'since_id' => array( 'type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint' ) ),
					'callback'            => static function ( WP_REST_Request $req ) {
						$res = DoctorX_Hardening_Activity::query( array( 'after_id' => max( 0, (int) $req['since_id'] ), 'per_page' => 1 ) );
						return rest_ensure_response( array( 'new_events' => (int) $res['total'] ) );
					},
				)
			);
		}
		if ( $more ) {
			register_rest_route(
				$ns,
				'/activity/(?P<id>\d+)/notes',
				array(
					'methods'             => 'POST',
					'permission_callback' => $view,
					'args'                => array( 'note' => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_textarea_field' ), 'remove' => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_key' ) ),
					'callback'            => static function ( WP_REST_Request $req ) {
						$r = self::note( (int) $req['id'], (string) $req['note'], sanitize_key( (string) $req['remove'] ) );
						return is_wp_error( $r ) ? new WP_Error( $r->get_error_code(), $r->get_error_message(), array( 'status' => 'note_empty' === $r->get_error_code() ? 400 : 403 ) ) : rest_ensure_response( array( 'ok' => (bool) $r ) );
					},
				)
			);
		}
		if ( ! $more ) {
			return;
		}
		register_rest_route(
			$ns,
			'/activity/(?P<id>\d+)',
			array(
				'methods'             => 'GET',
				'permission_callback' => $view,
				'callback'            => static function ( WP_REST_Request $req ) {
					$res = DoctorX_Hardening_Activity::query( array( 'id' => (int) $req['id'], 'per_page' => 1 ) );
					return $res['rows'] ? rest_ensure_response( self::plain_rows( $res['rows'] )[0] ) : new WP_Error( 'not_found', __( 'There is no such event, or you may not read it.', 'doctorx-hardening' ), array( 'status' => 404 ) );
				},
			)
		);
		register_rest_route(
			$ns,
			'/activity/stats',
			array(
				'methods'             => 'GET',
				'permission_callback' => $view,
				'callback'            => static function ( WP_REST_Request $req ) {
					return rest_ensure_response( self::stats( null !== $req['range'] ? sanitize_key( (string) $req['range'] ) : '30' ) );
				},
			)
		);
		register_rest_route(
			$ns,
			'/activity/user-card/(?P<id>\d+)',
			array(
				'methods'             => 'GET',
				'permission_callback' => static function () {
					return current_user_can( DoctorX_Hardening_Activity::view_cap() ) && current_user_can( 'list_users' );
				},
				'callback'            => static function ( WP_REST_Request $req ) {
					return rest_ensure_response( self::card_data( (int) $req['id'] ) );
				},
			)
		);
		// Alerts and forwarding (Simple History Premium manages them over the REST API too): administrators only;
		// destinations are listed without their secrets, which are set on the screen or with WP-CLI only.
		$admin = static function () {
			return current_user_can( 'manage_options' ) && current_user_can( DoctorX_Hardening_Activity::view_cap() );
		};
		register_rest_route(
			$ns,
			'/activity/alerts',
			array(
				array(
					'methods'             => 'GET',
					'permission_callback' => $admin,
					'callback'            => static function () {
						$s = DoctorX_Hardening_Activity::settings();
						return rest_ensure_response( array( 'on' => (bool) $s['alerts'], 'destinations' => $s['alert_dest'], 'rules' => $s['alert_rules'], 'status' => DoctorX_Hardening_Activity_Alerts::status(), 'presets' => array_map( static function ( $p ) { return $p[0]; }, DoctorX_Hardening_Activity_Alerts::presets() ) ) );
					},
				),
				array(
					'methods'             => 'POST',
					'permission_callback' => $admin,
					'args'                => array(
						'name'       => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field' ),
						'preset'     => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_key' ),
						'loggers'    => array( 'type' => 'array', 'items' => array( 'type' => 'string' ), 'default' => array(), 'sanitize_callback' => array( __CLASS__, 'rest_text_list' ) ),
						'keys'       => array( 'type' => 'array', 'items' => array( 'type' => 'string' ), 'default' => array(), 'sanitize_callback' => array( __CLASS__, 'rest_text_list' ) ),
						'level'      => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_key' ),
						'text'       => array( 'type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field' ),
						'dest'       => array( 'type' => 'array', 'items' => array( 'type' => 'string' ), 'default' => array(), 'sanitize_callback' => array( __CLASS__, 'rest_text_list' ) ),
						'max_hour'   => array( 'type' => 'integer', 'default' => 20, 'minimum' => 1, 'maximum' => 1000, 'sanitize_callback' => 'absint' ),
					),
					'callback'            => static function ( WP_REST_Request $req ) {
						$s    = DoctorX_Hardening_Activity::settings();
						$rule = array( 'name' => sanitize_text_field( (string) $req['name'] ), 'on' => 1, 'max_hour' => (int) $req['max_hour'], 'dest' => array_values( array_intersect( array_keys( (array) $s['alert_dest'] ), array_map( 'strval', (array) $req['dest'] ) ) ) );
						$p    = sanitize_key( (string) $req['preset'] );
						if ( '' !== $p ) {
							if ( ! isset( DoctorX_Hardening_Activity_Alerts::presets()[ $p ] ) ) {
								return new WP_Error( 'preset', __( 'There is no such ready rule.', 'doctorx-hardening' ), array( 'status' => 400 ) );
							}
							$rule['preset'] = $p;
						}
						foreach ( array( 'loggers', 'keys' ) as $k ) {
							if ( $req[ $k ] ) {
								$rule[ $k ] = array_values( array_map( 'sanitize_text_field', array_map( 'strval', (array) $req[ $k ] ) ) );
							}
						}
						if ( isset( DoctorX_Hardening_Activity::levels()[ (string) $req['level'] ] ) ) {
							$rule['level'] = (string) $req['level'];
						}
						if ( '' !== (string) $req['text'] ) {
							$rule['text'] = sanitize_text_field( (string) $req['text'] );
						}
						$id                       = strtolower( wp_generate_password( 8, false ) );
						$s['alert_rules'][ $id ] = $rule;
						DoctorX_Hardening_Activity_More::save_settings( $s );
						return rest_ensure_response( array( 'id' => $id, 'rule' => $rule ) );
					},
				),
			)
		);
		register_rest_route(
			$ns,
			'/activity/forwarding',
			array(
				'methods'             => 'GET',
				'permission_callback' => $admin,
				'callback'            => static function () {
					$s = DoctorX_Hardening_Activity::settings();
					return rest_ensure_response( array( 'on' => (bool) $s['forward'], 'destinations' => $s['forward_dest'], 'status' => DoctorX_Hardening_Activity_Forward::status() ) );
				},
			)
		);
		register_rest_route(
			$ns,
			'/activity/search-options',
			array(
				'methods'             => 'GET',
				'permission_callback' => $view,
				'callback'            => static function () {
					$l     = DoctorX_Hardening_Activity::readable_loggers();
					$kinds = array();
					foreach ( DoctorX_Hardening_Activity::catalogue() as $logger => $c ) {
						if ( true === $l || in_array( $logger, (array) $l, true ) ) {
							$kinds[] = array( 'logger' => $logger, 'name' => DoctorX_Hardening_Activity::logger_name( $logger ), 'messages' => isset( $c['messages'] ) ? array_keys( (array) $c['messages'] ) : array() );
						}
					}
					return rest_ensure_response( array( 'levels' => DoctorX_Hardening_Activity::levels(), 'initiators' => DoctorX_Hardening_Activity::initiators(), 'kinds' => $kinds, 'date_presets' => array( 1, 7, 14, 30, 60 ) ) );
				},
			)
		);
	}
}
