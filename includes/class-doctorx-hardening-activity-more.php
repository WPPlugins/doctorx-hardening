<?php
/**
 * "Activity record: more settings": the one screen that switches on what 0.5.0 adds (Simple History free 5.36,
 * Premium, Extended Settings and its add-ons). Everything on it starts OFF; nothing here changes what visitors see.
 *
 * Saved through admin-post.php (action drxh_activity_more, a nonce, administrators only) into the record's own
 * option, so the record keeps reading one autoloaded option (no new query on a page view). Secrets go to the vault
 * and are never shown again. Each change is recorded as "Changed the settings of the activity record" (secrets
 * named, never their values).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_More {

	const SLUG = 'drxh-activity-more';

	/** The switches on this screen (0/1). */
	const SWITCHES = array( 'richer', 'since_visit', 'notes', 'entries', 'plugin_loggers', 'detective', 'geo_dns', 'geo_map', 'palette', 'post_column', 'abilities', 'network_bar', 'this_page', 'json_feed', 'rest_more', 'report_rich', 'purge_notice', 'alerts', 'forward' );

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::SLUG ), $args ), admin_url( DoctorX_Hardening_Activity_Admin::sub_base() ) );
	}

	/** Hooked from the record's admin part (only while the record is on). */
	public static function init() {
		add_action( 'admin_post_drxh_activity_more', array( __CLASS__, 'save' ) );
	}

	/** The fields this screen's forms send (save() reads these and nothing else). */
	const FIELDS = array( 'do', 'id', 'type', 'name', 'to', 'chat_id', 'host', 'port', 'proto', 'app', 'facility', 'ident', 'region', 'service', 'tags', 'url', 'index', 'sourcetype', 'name_db', 'user', 'table', 'tls', 'dbname', 'monitor', 'failed_max', 'file_format', 'stealth', 'viewer_roles', 'post_panel', 'muted', 'geo', 'geo_mmdb', 'forget_ipinfo', 'forget_google_maps', 'q', 'max_hour', 'preset', 'loggers', 'keys', 'initiators', 'roles', 'level', 'text', 'object_id', 'dest' );

	/**
	 * Fields that hold a token, key or password. These are kept as typed, but for control characters and the spaces
	 * around them: cleaning them as text would change a key or password (sanitize_text_field() drops a "<", "%20" or
	 * two spaces). They are only sealed into the vault (DoctorX_Hardening_Activity_Vault), never shown or put in a page.
	 * A webhook address is a web address and is cleaned as one.
	 */
	const SECRETS = array( 'secret_ipinfo', 'secret_google_maps', 'secret_bot_token', 'secret_signing_secret', 'secret_token', 'secret_api_key', 'secret_password' );

	/**
	 * The form's values: only this screen's own fields (FIELDS, SECRETS, the switches and secret_url), each sanitized as
	 * it is read: lists item by item, web addresses as web addresses, other text with its lines kept, secrets as above.
	 * Every value is checked again where it is used.
	 *
	 * @return array
	 */
	private static function posted() {
		$p = array();
		// Only this screen's own form: its nonce (checked by save() first) is checked here again, with the capability.
		if ( ! isset( $_REQUEST['_wpnonce'] ) || ! self::allowed() || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_activity_more' ) ) {
			return $p;
		}
		foreach ( array_merge( self::FIELDS, self::SWITCHES, array( 'secret_url' ) ) as $k ) {
			if ( ! isset( $_POST[ $k ] ) ) {
				continue;
			}
			if ( is_array( $_POST[ $k ] ) ) {
				$p[ $k ] = map_deep( wp_unslash( $_POST[ $k ] ), 'sanitize_text_field' );
			} elseif ( 'url' === $k || 'secret_url' === $k ) {
				$p[ $k ] = esc_url_raw( trim( wp_unslash( (string) $_POST[ $k ] ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cleaned as a web address by esc_url_raw(), after the spaces around it are cut (a pasted address often ends in one).
			} else {
				$p[ $k ] = sanitize_textarea_field( wp_unslash( (string) $_POST[ $k ] ) );
			}
		}
		foreach ( self::SECRETS as $k ) {
			if ( isset( $_POST[ $k ] ) && is_string( $_POST[ $k ] ) ) {
				// A token, key or password, kept as typed (see SECRETS): control characters removed, sealed, never output.
				$p[ $k ] = trim( (string) preg_replace( '/[\x00-\x1F\x7F]/', '', wp_unslash( $_POST[ $k ] ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			}
		}
		return $p;
	}

	/**
	 * Keep the settings (and record what changed, secrets left out).
	 *
	 * @param array $new Whole settings.
	 */
	public static function save_settings( array $new ) {
		$now = DoctorX_Hardening_Activity::settings();
		$new = array_intersect_key( array_merge( $now, $new ), DoctorX_Hardening_Activity::defaults() );
		$changed = array();
		foreach ( $new as $k => $v ) {
			if ( 'rss_secret' !== $k && wp_json_encode( $v ) !== wp_json_encode( $now[ $k ] ) ) {
				$changed[ $k ] = array( 'old' => $now[ $k ], 'new' => $v );
			}
		}
		DoctorX_Hardening_Activity_Admin::save_own( $new );
		if ( empty( $new['forward'] ) && wp_next_scheduled( DoctorX_Hardening_Activity_Forward::RETRY_HOOK ) ) {
			wp_clear_scheduled_hook( DoctorX_Hardening_Activity_Forward::RETRY_HOOK ); // The backlog's job exists only while forwarding is on.
		}
		if ( $changed && ! empty( $new['on'] ) ) {
			DoctorX_Hardening_Activity::log( DoctorX_Hardening_Activity::OWN, 'modified_settings', 'info', array( 'changes' => $changed ) );
		}
	}

	/** "a@b.ca, *@team.ca" with anything else dropped. */
	public static function clean_stealth( $list ) {
		$out = array();
		foreach ( preg_split( '/[\s,;]+/', strtolower( (string) $list ) ) as $one ) {
			if ( 0 === strpos( $one, '*@' ) && preg_match( '/^\*@[a-z0-9.-]+\.[a-z]{2,}$/', $one ) ) {
				$out[] = $one;
			} elseif ( is_email( $one ) ) {
				$out[] = $one;
			}
		}
		return implode( ', ', array_unique( $out ) );
	}

	/** A short random id for a destination or a rule. */
	private static function new_id() {
		return strtolower( wp_generate_password( 8, false ) );
	}

	/** Tell the next screen what happened. */
	private static function say( $text, $ok = true ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'said', array( (string) $text, (bool) $ok ), 5 * MINUTE_IN_SECONDS );
	}

	/** Every form of the screen comes here. */
	/** @return bool An administrator who may see the record (stealth mode applies here too). */
	public static function allowed() {
		return current_user_can( 'manage_options' ) && current_user_can( DoctorX_Hardening_Activity::view_cap() );
	}

	public static function save() {
		if ( ! self::allowed() ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_activity_more' );
		$p    = self::posted();
		$do   = isset( $p['do'] ) ? sanitize_key( (string) $p['do'] ) : '';
		$s    = DoctorX_Hardening_Activity::settings();
		$back = self::url();
		switch ( $do ) {
			case 'save':
				foreach ( self::SWITCHES as $k ) {
					$s[ $k ] = empty( $p[ $k ] ) ? 0 : 1;
				}
				$s['monitor']      = array_values( array_intersect( array( 'mail', 'http', 'cron', 'rest' ), array_map( 'strval', (array) ( isset( $p['monitor'] ) ? $p['monitor'] : array() ) ) ) );
				$s['failed_max']   = isset( $p['failed_max'] ) ? max( 0, min( 1000000, (int) $p['failed_max'] ) ) : 0;
				$s['file_format']  = isset( $p['file_format'] ) && in_array( $p['file_format'], array( 'text', 'jsonl', 'logfmt', 'rfc5424' ), true ) ? (string) $p['file_format'] : 'text';
				$stealth           = self::clean_stealth( isset( $p['stealth'] ) ? (string) $p['stealth'] : '' );
				/* A list that leaves out the person saving it would close the record to them (only WP-CLI opens it
				   again): that list is not taken, the one in force stays. */
				$locked_out        = ! DoctorX_Hardening_Activity::stealth_allows( (string) wp_get_current_user()->user_email, $stealth );
				$s['stealth']      = $locked_out ? $s['stealth'] : $stealth;
				$roles             = array_keys( wp_roles()->roles );
				$s['viewer_roles'] = array_values( array_intersect( $roles, array_diff( array_map( 'strval', (array) ( isset( $p['viewer_roles'] ) ? $p['viewer_roles'] : array() ) ), array( 'administrator' ) ) ) );
				$types             = array_keys( get_post_types( array( 'show_ui' => true ) ) );
				$s['post_panel']   = array_values( array_intersect( $types, array_map( 'strval', (array) ( isset( $p['post_panel'] ) ? $p['post_panel'] : array() ) ) ) );
				$known             = array();
				foreach ( DoctorX_Hardening_Activity::catalogue() as $logger => $c ) {
					$known[] = $logger;
					foreach ( array_keys( isset( $c['messages'] ) ? (array) $c['messages'] : array() ) as $key ) {
						$known[] = $logger . ':' . $key;
					}
				}
				$s['muted'] = array_values( array_intersect( $known, array_map( 'strval', (array) ( isset( $p['muted'] ) ? $p['muted'] : array() ) ) ) );
				$s['geo']   = isset( $p['geo'] ) && in_array( $p['geo'], array( '', 'mmdb', 'ipinfo' ), true ) ? (string) $p['geo'] : '';
				$mmdb       = isset( $p['geo_mmdb'] ) ? trim( sanitize_text_field( (string) $p['geo_mmdb'] ) ) : '';
				$s['geo_mmdb'] = '' === $mmdb || ( '.mmdb' === strtolower( substr( $mmdb, -5 ) ) && false === strpos( $mmdb, '..' ) && 0 === strpos( $mmdb, '/' ) ) ? $mmdb : $s['geo_mmdb'];
				foreach ( array( 'ipinfo' => 'geo:ipinfo', 'google_maps' => 'geo:google_maps' ) as $field => $vault ) {
					if ( isset( $p[ 'secret_' . $field ] ) && '' !== trim( (string) $p[ 'secret_' . $field ] ) ) {
						DoctorX_Hardening_Activity_Vault::put( $vault, trim( (string) $p[ 'secret_' . $field ] ) );
					}
					if ( ! empty( $p[ 'forget_' . $field ] ) ) {
						DoctorX_Hardening_Activity_Vault::put( $vault, '' );
					}
				}
				self::save_settings( $s );
				if ( $locked_out ) {
					self::say( __( 'Saved, except stealth mode: that list leaves out your own address, so the record would be closed to you. Add your address to the list and save again.', 'doctorx-hardening' ), false );
				} else {
					self::say( __( 'Saved.', 'doctorx-hardening' ) );
				}
				break;

			case 'add_alert_dest':
			case 'add_fwd':
				$alert = 'add_alert_dest' === $do;
				$type  = isset( $p['type'] ) ? sanitize_key( (string) $p['type'] ) : '';
				$all   = $alert ? DoctorX_Hardening_Activity_Alerts::types() : DoctorX_Hardening_Activity_Forward::types();
				if ( ! isset( $all[ $type ] ) ) {
					self::say( __( 'Choose a kind of destination.', 'doctorx-hardening' ), false );
					break;
				}
				$id = self::new_id();
				$d  = array( 'type' => $type, 'name' => isset( $p['name'] ) && '' !== trim( (string) $p['name'] ) ? sanitize_text_field( (string) $p['name'] ) : $all[ $type ] );
				foreach ( array( 'to', 'chat_id', 'host', 'port', 'proto', 'app', 'facility', 'ident', 'region', 'service', 'tags', 'url', 'index', 'sourcetype', 'name_db', 'user', 'table', 'tls' ) as $k ) {
					if ( isset( $p[ $k ] ) && '' !== (string) $p[ $k ] && ! in_array( $k, $alert ? DoctorX_Hardening_Activity_Alerts::secret_fields( $type ) : DoctorX_Hardening_Activity_Forward::secret_fields( $type ), true ) ) {
						$d[ 'name_db' === $k ? 'name' : $k ] = 'port' === $k ? (int) $p[ $k ] : ( 'url' === $k ? esc_url_raw( (string) $p[ $k ] ) : sanitize_text_field( (string) $p[ $k ] ) );
					}
				}
				if ( 'db' === $type && isset( $p['dbname'] ) ) {
					$d['name'] = sanitize_text_field( (string) $p['dbname'] );
					$d['label'] = isset( $p['name'] ) ? sanitize_text_field( (string) $p['name'] ) : '';
				}
				if ( 'email' === $type ) {
					$to = array();
					foreach ( preg_split( '/[\s,;]+/', isset( $p['to'] ) ? (string) $p['to'] : '' ) as $e ) {
						if ( is_email( $e ) ) {
							$to[] = sanitize_email( $e );
						}
					}
					$d['to'] = implode( ', ', $to );
				}
				foreach ( $alert ? DoctorX_Hardening_Activity_Alerts::secret_fields( $type ) : DoctorX_Hardening_Activity_Forward::secret_fields( $type ) as $sf ) {
					if ( isset( $p[ 'secret_' . $sf ] ) && '' !== trim( (string) $p[ 'secret_' . $sf ] ) ) {
						DoctorX_Hardening_Activity_Vault::put( ( $alert ? 'alert:' : 'forward:' ) . $id . ':' . $sf, trim( (string) $p[ 'secret_' . $sf ] ) );
					}
				}
				if ( $alert ) {
					$s['alert_dest'][ $id ] = $d;
				} else {
					$d['on']                  = 1;
					$s['forward_dest'][ $id ] = $d;
				}
				self::save_settings( $s );
				/* translators: %s: destination name */
				self::say( sprintf( __( 'Added "%s". Send a test to check it.', 'doctorx-hardening' ), 'db' === $type && ! empty( $d['label'] ) ? $d['label'] : $d['name'] ) );
				$back .= $alert ? '#drx-m-alerts' : '#drx-m-forward';
				break;

			case 'del_alert_dest':
			case 'del_fwd':
				$alert = 'del_alert_dest' === $do;
				$id    = isset( $p['id'] ) ? sanitize_key( (string) $p['id'] ) : '';
				if ( $alert ) {
					unset( $s['alert_dest'][ $id ] );
					foreach ( $s['alert_rules'] as $rid => $r ) {
						$s['alert_rules'][ $rid ]['dest'] = array_values( array_diff( (array) ( isset( $r['dest'] ) ? $r['dest'] : array() ), array( $id ) ) );
					}
				} else {
					unset( $s['forward_dest'][ $id ] );
				}
				DoctorX_Hardening_Activity_Vault::forget( ( $alert ? 'alert:' : 'forward:' ) . $id . ':' );
				self::save_settings( $s );
				if ( ! $alert ) {
					DoctorX_Hardening_Activity_Forward::forget( $id ); // Its backlog goes with it (the events stay in the record).
				}
				self::say( __( 'Removed, with its secrets.', 'doctorx-hardening' ) );
				$back .= $alert ? '#drx-m-alerts' : '#drx-m-forward';
				break;

			case 'toggle_fwd':
				$id = isset( $p['id'] ) ? sanitize_key( (string) $p['id'] ) : '';
				if ( isset( $s['forward_dest'][ $id ] ) ) {
					$s['forward_dest'][ $id ]['on'] = empty( $s['forward_dest'][ $id ]['on'] ) ? 1 : 0;
					self::save_settings( $s );
				}
				$back .= '#drx-m-forward';
				break;

			case 'test_alert_dest':
			case 'test_fwd':
				$id  = isset( $p['id'] ) ? sanitize_key( (string) $p['id'] ) : '';
				$res = 'test_fwd' === $do ? DoctorX_Hardening_Activity_Forward::test( $id ) : DoctorX_Hardening_Activity_Alerts::test( $id );
				/* translators: %s: the error */
				self::say( true === $res ? __( 'The test was sent.', 'doctorx-hardening' ) : sprintf( __( 'The test was not sent: %s', 'doctorx-hardening' ), $res ), true === $res );
				$back .= 'test_fwd' === $do ? '#drx-m-forward' : '#drx-m-alerts';
				break;

			case 'add_rule':
			case 'rule_from_search':
				if ( 'rule_from_search' === $do ) {
					$q    = array_map( 'sanitize_text_field', array_map( 'strval', (array) ( isset( $p['q'] ) ? $p['q'] : array() ) ) );
					$rule = DoctorX_Hardening_Activity_Alerts::rule_from_filters( $q );
					$rule['dest'] = array_keys( (array) $s['alert_dest'] );
				} else {
					$rule = array( 'on' => 1, 'max_hour' => isset( $p['max_hour'] ) ? max( 1, min( 1000, (int) $p['max_hour'] ) ) : 20 );
					$rule['name'] = isset( $p['name'] ) ? sanitize_text_field( (string) $p['name'] ) : '';
					$preset       = isset( $p['preset'] ) ? sanitize_key( (string) $p['preset'] ) : '';
					if ( '' !== $preset && isset( DoctorX_Hardening_Activity_Alerts::presets()[ $preset ] ) ) {
						$rule['preset'] = $preset;
						if ( '' === $rule['name'] ) {
							$rule['name'] = DoctorX_Hardening_Activity_Alerts::presets()[ $preset ][0];
						}
					} else {
						foreach ( array( 'loggers', 'keys', 'initiators', 'roles' ) as $k ) {
							$v = isset( $p[ $k ] ) ? ( is_array( $p[ $k ] ) ? $p[ $k ] : preg_split( '/[\s,]+/', (string) $p[ $k ] ) ) : array();
							$v = array_values( array_filter( array_map( 'sanitize_text_field', array_map( 'strval', $v ) ), 'strlen' ) );
							if ( $v ) {
								$rule[ $k ] = $v;
							}
						}
						if ( ! empty( $p['level'] ) && isset( DoctorX_Hardening_Activity::levels()[ $p['level'] ] ) ) {
							$rule['level'] = (string) $p['level'];
						}
						if ( ! empty( $p['text'] ) ) {
							$rule['text'] = sanitize_text_field( (string) $p['text'] );
						}
						if ( ! empty( $p['object_id'] ) ) {
							$rule['object_id'] = (int) $p['object_id'];
						}
						if ( ! empty( $p['user'] ) ) {
							$rule['user'] = sanitize_text_field( (string) $p['user'] );
						}
						if ( '' === $rule['name'] ) {
							$rule['name'] = __( 'My rule', 'doctorx-hardening' );
						}
					}
					$rule['dest'] = array_values( array_intersect( array_keys( (array) $s['alert_dest'] ), array_map( 'strval', (array) ( isset( $p['dest'] ) ? $p['dest'] : array() ) ) ) );
				}
				$s['alert_rules'][ self::new_id() ] = $rule;
				self::save_settings( $s );
				self::say( $rule['dest'] ? __( 'The rule was added.', 'doctorx-hardening' ) : __( 'The rule was added, but it has no destination yet: it sends nothing until it has one.', 'doctorx-hardening' ), (bool) $rule['dest'] );
				$back .= '#drx-m-alerts';
				break;

			case 'del_rule':
			case 'toggle_rule':
				$id = isset( $p['id'] ) ? sanitize_key( (string) $p['id'] ) : '';
				if ( isset( $s['alert_rules'][ $id ] ) ) {
					if ( 'del_rule' === $do ) {
						unset( $s['alert_rules'][ $id ] );
					} else {
						$s['alert_rules'][ $id ]['on'] = empty( $s['alert_rules'][ $id ]['on'] ) ? 1 : 0;
					}
					self::save_settings( $s );
				}
				$back .= '#drx-m-alerts';
				break;

			case 'report_test':
				$me = wp_get_current_user();
				/* translators: %s: email address */
				self::say( DoctorX_Hardening_Activity_Extras::maybe_report( $me->user_email ) ? sprintf( __( 'The weekly email was sent to %s.', 'doctorx-hardening' ), $me->user_email ) : __( 'The weekly email could not be sent.', 'doctorx-hardening' ) );
				$back .= '#drx-m-report';
				break;
		}
		wp_safe_redirect( $back );
		exit;
	}

	/* ------------------------------------------------------------------ the screen */

	/** A secret's line: kept / not kept / does not open; never its value. */
	private static function secret_field( $name, $vault_id, $label ) {
		$state = DoctorX_Hardening_Activity_Vault::state( $vault_id );
		$said  = array(
			'none'   => __( 'none kept', 'doctorx-hardening' ),
			'kept'   => __( 'kept (sealed, it is not shown again)', 'doctorx-hardening' ),
			'broken' => __( 'kept, but it cannot be opened on this site any more: enter it again', 'doctorx-hardening' ),
		);
		echo '<label>' . esc_html( $label ) . ' <input type="password" autocomplete="new-password" name="' . esc_attr( $name ) . '" value="" size="30"></label> <span class="description">' . esc_html( $said[ $state ] ) . '</span>';
	}

	private static function box( array $s, $key, $label, $help = '' ) {
		echo '<label><input type="checkbox" name="' . esc_attr( $key ) . '" value="1" ' . checked( ! empty( $s[ $key ] ), true, false ) . '> ' . esc_html( $label ) . '</label>' . ( '' !== $help ? '<br><span class="description">' . esc_html( $help ) . '</span>' : '' ) . '<br>';
	}

	private static function status_text( array $st ) {
		$parts = array();
		if ( ! empty( $st['ok_at'] ) ) {
			/* translators: %s: how long ago */
			$parts[] = sprintf( __( 'OK (%s ago)', 'doctorx-hardening' ), human_time_diff( (int) $st['ok_at'] ) );
		}
		if ( ! empty( $st['fail_at'] ) && ( empty( $st['ok_at'] ) || $st['fail_at'] > $st['ok_at'] ) ) {
			/* translators: 1: how long ago, 2: the error */
			$parts[] = sprintf( __( 'failed %1$s ago: %2$s', 'doctorx-hardening' ), human_time_diff( (int) $st['fail_at'] ), isset( $st['error'] ) ? $st['error'] : '' );
		}
		return $parts ? implode( '; ', $parts ) : __( 'nothing sent yet', 'doctorx-hardening' );
	}

	private static function form_open( $do, $id = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( '' !== $id ? ' id="' . esc_attr( $id ) . '"' : '' ) . '><input type="hidden" name="action" value="drxh_activity_more"><input type="hidden" name="do" value="' . esc_attr( $do ) . '">';
		wp_nonce_field( 'drxh_activity_more' );
	}

	private static function small_button( $do, $id, $label, $danger = false ) {
		self::form_open( $do );
		echo '<input type="hidden" name="id" value="' . esc_attr( $id ) . '"><button class="button button-small' . ( $danger ? ' button-link-delete' : '' ) . '">' . esc_html( $label ) . '</button></form>';
	}

	public static function render() {
		if ( ! self::allowed() ) {
			wp_die( esc_html__( 'You do not have permission to see this page.', 'doctorx-hardening' ) );
		}
		$s    = DoctorX_Hardening_Activity::settings();
		$said = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'said' );
		?>
		<div class="wrap" id="drx-activity-more">
			<h1><?php esc_html_e( 'Activity record: more settings', 'doctorx-hardening' ); ?></h1>
			<p><a href="<?php echo esc_url( DoctorX_Hardening_Activity_Admin::url() ); ?>">&larr; <?php esc_html_e( 'Back to the activity record', 'doctorx-hardening' ); ?></a></p>
			<p class="description" style="max-width:900px"><?php esc_html_e( 'Everything on this screen starts switched off. Alerts and forwarding send nothing until you switch them on and connect a destination. Nothing here changes what visitors see.', 'doctorx-hardening' ); ?></p>
			<?php if ( is_array( $said ) ) : ?>
				<div class="notice <?php echo $said[1] ? 'notice-success' : 'notice-error'; ?> inline" id="drx-m-said"><p><?php echo esc_html( $said[0] ); ?></p></div>
			<?php endif; ?>

			<?php self::form_open( 'save', 'drx-m-main' ); ?>
			<div class="drx-m-card" id="drx-m-screen">
				<h2><?php esc_html_e( 'The record\'s screen', 'doctorx-hardening' ); ?></h2>
				<?php
				self::box( $s, 'richer', __( 'Richer screen: "5 minutes ago", what changed (before and after), image previews, cards about people, date presets, message types, address ranges, leave-out filters, more download formats, busy hours and days', 'doctorx-hardening' ) );
				self::box( $s, 'since_visit', __( 'Mark what is new since my last visit, and say when new events arrive while the screen is open', 'doctorx-hardening' ) );
				self::box( $s, 'notes', __( 'Notes on events', 'doctorx-hardening' ) );
				self::box( $s, 'entries', __( 'Entries added by hand (dated now or in the past)', 'doctorx-hardening' ) );
				self::box( $s, 'purge_notice', __( 'Say when the oldest events are about to be removed', 'doctorx-hardening' ) );
				self::box( $s, 'post_column', __( 'A "History" column in the posts and pages lists', 'doctorx-hardening' ) );
				self::box( $s, 'this_page', __( 'Admin bar: "Events for this page"', 'doctorx-hardening' ) );
				self::box( $s, 'palette', __( 'Commands in WordPress\'s command palette (Ctrl+K)', 'doctorx-hardening' ) );
				if ( is_multisite() ) {
					self::box( $s, 'network_bar', __( 'Each site\'s record in the admin bar\'s My Sites menu', 'doctorx-hardening' ) );
				}
				?>
				<p><?php esc_html_e( 'An "Activity" panel in the editor of:', 'doctorx-hardening' ); ?></p>
				<div class="drx-m-grid">
					<?php foreach ( get_post_types( array( 'show_ui' => true, 'show_in_rest' => true ), 'objects' ) as $pt ) : ?>
						<?php if ( in_array( $pt->name, array( 'wp_block', 'wp_template', 'wp_template_part', 'wp_navigation' ), true ) ) { continue; } ?>
						<label><input type="checkbox" name="post_panel[]" value="<?php echo esc_attr( $pt->name ); ?>" <?php checked( in_array( $pt->name, (array) $s['post_panel'], true ) ); ?>> <?php echo esc_html( $pt->labels->name ); ?></label>
					<?php endforeach; ?>
				</div>
			</div>

			<div class="drx-m-card" id="drx-m-access">
				<h2><?php esc_html_e( 'Who may see it', 'doctorx-hardening' ); ?></h2>
				<p><?php esc_html_e( 'Besides administrators, these roles may open the record (each reads the kinds of events its role may manage):', 'doctorx-hardening' ); ?></p>
				<div class="drx-m-grid">
					<?php foreach ( wp_roles()->role_names as $role => $name ) : ?>
						<?php if ( 'administrator' === $role ) { continue; } ?>
						<label><input type="checkbox" name="viewer_roles[]" value="<?php echo esc_attr( $role ); ?>" <?php checked( in_array( $role, (array) $s['viewer_roles'], true ) ); ?>> <?php echo esc_html( translate_user_role( $name ) ); ?></label>
					<?php endforeach; ?>
				</div>
				<p class="description"><?php esc_html_e( 'None ticked: as set on Settings → Hardening ("Who may read it").', 'doctorx-hardening' ); ?></p>
				<p><label for="drx-m-stealth"><strong><?php esc_html_e( 'Stealth mode', 'doctorx-hardening' ); ?></strong></label><br>
					<textarea id="drx-m-stealth" name="stealth" rows="2" cols="60" placeholder="you@example.com, *@yourteam.example"><?php echo esc_textarea( (string) $s['stealth'] ); ?></textarea><br>
					<span class="description"><?php esc_html_e( 'Only the people named here (an email address, or *@domain for everybody at a domain) see the record, its menu, its dashboard box and admin bar link, whatever their role. Empty: off.', 'doctorx-hardening' ); ?></span></p>
			</div>

			<div class="drx-m-card" id="drx-m-record">
				<h2><?php esc_html_e( 'What is recorded', 'doctorx-hardening' ); ?></h2>
				<?php
				$present = DoctorX_Hardening_Activity_Plugins::present();
				/* translators: %s: plugin names */
				self::box( $s, 'plugin_loggers', __( 'What other plugins do: Advanced Custom Fields, Beaver Builder, Duplicate Post, Elementor, Enable Media Replace, Gravity Forms, Jetpack, Limit Login Attempts, Redirection, User Switching, WooCommerce, WPForms, WP Crontrol, the WordPress AI plugin and API keys of connectors (each only while it is installed)', 'doctorx-hardening' ), $present ? sprintf( __( 'Installed here: %s', 'doctorx-hardening' ), implode( ', ', array_map( array( 'DoctorX_Hardening_Activity', 'logger_name' ), $present ) ) ) : __( 'None of them is installed here.', 'doctorx-hardening' ) );
				?>
				<p><strong><?php esc_html_e( 'Debug and monitor', 'doctorx-hardening' ); ?></strong> <span class="description"><?php esc_html_e( '(many events: switch on while you look into something)', 'doctorx-hardening' ); ?></span></p>
				<div class="drx-m-grid">
					<?php foreach ( array( 'mail' => __( 'Emails sent', 'doctorx-hardening' ), 'http' => __( 'Requests this site makes to other sites', 'doctorx-hardening' ), 'cron' => __( 'Scheduled jobs that ran', 'doctorx-hardening' ), 'rest' => __( 'REST API requests', 'doctorx-hardening' ) ) as $k => $label ) : ?>
						<label><input type="checkbox" name="monitor[]" value="<?php echo esc_attr( $k ); ?>" <?php checked( in_array( $k, (array) $s['monitor'], true ) ); ?>> <?php echo esc_html( $label ); ?></label>
					<?php endforeach; ?>
				</div>
				<?php self::box( $s, 'detective', __( 'Detective mode: keep the request\'s details with each event (address, page, browser, the code that called)', 'doctorx-hardening' ), __( 'Keep it on only while you look into something.', 'doctorx-hardening' ) ); ?>
				<p><label><?php esc_html_e( 'Record at most', 'doctorx-hardening' ); ?> <input type="number" min="0" class="small-text" name="failed_max" value="<?php echo esc_attr( (string) $s['failed_max'] ); ?>"> <?php esc_html_e( 'failed sign-ins in 24 hours (0: no limit)', 'doctorx-hardening' ); ?></label>
					<?php
					$skipped = (int) get_option( 'doctorx_hardening_activity_failed_skipped', 0 );
					if ( $skipped ) {
						/* translators: %s: number */
						echo '<br><span class="description" id="drx-m-skipped">' . esc_html( sprintf( __( 'So far, %s failed sign-ins were counted here instead of being recorded.', 'doctorx-hardening' ), number_format_i18n( $skipped ) ) ) . '</span>';
					}
					?>
				</p>
				<details id="drx-m-muted"><summary><?php esc_html_e( 'Message control: kinds and single events not to record', 'doctorx-hardening' ); ?> (<?php echo esc_html( (string) count( (array) $s['muted'] ) ); ?>)</summary>
					<?php foreach ( DoctorX_Hardening_Activity::catalogue() as $logger => $c ) : ?>
						<?php if ( empty( $c['messages'] ) || 'SimpleHistoryLogger' === $logger ) { continue; } ?>
						<p style="margin:8px 0 2px"><label><input type="checkbox" name="muted[]" value="<?php echo esc_attr( $logger ); ?>" <?php checked( in_array( $logger, (array) $s['muted'], true ) ); ?>> <strong><?php echo esc_html( DoctorX_Hardening_Activity::logger_name( $logger ) ); ?></strong> (<?php esc_html_e( 'all of it', 'doctorx-hardening' ); ?>)</label></p>
						<div class="drx-m-grid" style="margin-left:24px">
							<?php foreach ( (array) $c['messages'] as $key => $text ) : ?>
								<label><input type="checkbox" name="muted[]" value="<?php echo esc_attr( $logger . ':' . $key ); ?>" <?php checked( in_array( $logger . ':' . $key, (array) $s['muted'], true ) ); ?>> <?php echo esc_html( wp_html_excerpt( $text, 70, '…' ) ); ?></label>
							<?php endforeach; ?>
						</div>
					<?php endforeach; ?>
				</details>
			</div>

			<div class="drx-m-card" id="drx-m-out">
				<h2><?php esc_html_e( 'Files, feeds and the API', 'doctorx-hardening' ); ?></h2>
				<p><label><?php esc_html_e( 'Format of the daily log file:', 'doctorx-hardening' ); ?> <select name="file_format">
					<?php foreach ( array( 'text' => __( 'Plain text (as before)', 'doctorx-hardening' ), 'jsonl' => 'JSON Lines', 'logfmt' => 'logfmt', 'rfc5424' => __( 'Syslog (RFC 5424)', 'doctorx-hardening' ) ) as $k => $v ) : ?>
						<option value="<?php echo esc_attr( $k ); ?>" <?php selected( $s['file_format'], $k ); ?>><?php echo esc_html( $v ); ?></option>
					<?php endforeach; ?>
				</select></label> <span class="description"><?php esc_html_e( '(the log file itself is switched on under Settings → Hardening)', 'doctorx-hardening' ); ?></span></p>
				<?php
				self::box( $s, 'json_feed', __( 'Offer the feed also as a JSON Feed (its address with &format=json)', 'doctorx-hardening' ) );
				self::box( $s, 'rest_more', __( 'More REST API routes: one event, new events since, statistics, cards about people, search options', 'doctorx-hardening' ) );
				self::box( $s, 'abilities', __( 'Let AI agents read the record through WordPress\'s Abilities API (only for people who may read it)', 'doctorx-hardening' ) );
				?>
			</div>

			<div class="drx-m-card" id="drx-m-report">
				<h2><?php esc_html_e( 'Weekly email', 'doctorx-hardening' ); ?></h2>
				<?php self::box( $s, 'report_rich', __( 'Name who signed in and who failed to (with names tried and addresses), what was edited and by whom, plugin changes with versions, WordPress updates, uploads, comments and theme switches', 'doctorx-hardening' ) ); ?>
				<p class="description"><?php esc_html_e( 'The weekly email itself is switched on under Settings → Hardening.', 'doctorx-hardening' ); ?></p>
			</div>

			<div class="drx-m-card" id="drx-m-geo">
				<h2><?php esc_html_e( 'Where addresses are', 'doctorx-hardening' ); ?></h2>
				<p><label><input type="radio" name="geo" value="" <?php checked( '', $s['geo'] ); ?>> <?php esc_html_e( 'Do not look addresses up (nothing leaves this server)', 'doctorx-hardening' ); ?></label><br>
					<label><input type="radio" name="geo" value="mmdb" <?php checked( 'mmdb', $s['geo'] ); ?>> <?php esc_html_e( 'In a database file on this server (MaxMind GeoLite2, DB-IP Lite or IPinfo .mmdb): nothing leaves this server', 'doctorx-hardening' ); ?></label>
					<label><?php esc_html_e( 'File:', 'doctorx-hardening' ); ?> <input type="text" name="geo_mmdb" size="50" placeholder="/var/lib/geoip/GeoLite2-City.mmdb" value="<?php echo esc_attr( (string) $s['geo_mmdb'] ); ?>"></label>
					<?php if ( '' !== (string) $s['geo_mmdb'] && ! is_readable( (string) $s['geo_mmdb'] ) ) : ?><span class="description" style="color:#b32d2e"><?php esc_html_e( 'This file cannot be read.', 'doctorx-hardening' ); ?></span><?php endif; ?><br>
					<label><input type="radio" name="geo" value="ipinfo" <?php checked( 'ipinfo', $s['geo'] ); ?>> <?php esc_html_e( 'At ipinfo.io, with your own token, only when an administrator opens an address (the address is sent to ipinfo.io)', 'doctorx-hardening' ); ?></label>
					<?php self::secret_field( 'secret_ipinfo', 'geo:ipinfo', __( 'Token:', 'doctorx-hardening' ) ); ?></p>
				<?php
				self::box( $s, 'geo_dns', __( 'Also ask for the address\'s host name (reverse DNS) when somebody opens it', 'doctorx-hardening' ) );
				self::box( $s, 'geo_map', __( 'A map of where sign-ins came from on History insights (drawn here, addresses whose place is known only)', 'doctorx-hardening' ) );
				self::secret_field( 'secret_google_maps', 'geo:google_maps', __( 'Optional Google Maps key (Static Maps API) for a map image fetched by this server:', 'doctorx-hardening' ) );
				?>
				<br><label><input type="checkbox" name="forget_google_maps" value="1"> <?php esc_html_e( 'Forget the Google Maps key', 'doctorx-hardening' ); ?></label>
				<label><input type="checkbox" name="forget_ipinfo" value="1"> <?php esc_html_e( 'Forget the ipinfo.io token', 'doctorx-hardening' ); ?></label>
			</div>

			<div class="drx-m-card">
				<h2><?php esc_html_e( 'Alerts and forwarding', 'doctorx-hardening' ); ?></h2>
				<?php
				self::box( $s, 'alerts', __( 'Send alerts (by the rules below)', 'doctorx-hardening' ) );
				self::box( $s, 'forward', __( 'Forward every event (to the destinations below that are on)', 'doctorx-hardening' ) );
				?>
			</div>
			<p><button class="button button-primary" id="drx-m-save"><?php esc_html_e( 'Save', 'doctorx-hardening' ); ?></button></p>
			</form>

			<?php self::render_alerts( $s ); ?>
			<?php self::render_forward( $s ); ?>
			<?php self::render_backfill(); ?>
			<?php self::render_preview( $s ); ?>
		</div>
		<?php
	}

	/** Destination fields for a kind (non-secret ones as text, secret ones as passwords). */
	private static function dest_fields( $alert ) {
		$types = $alert ? DoctorX_Hardening_Activity_Alerts::types() : DoctorX_Hardening_Activity_Forward::types();
		echo '<label>' . esc_html__( 'Kind', 'doctorx-hardening' ) . ' <select name="type" required><option value="">—</option>';
		foreach ( $types as $k => $v ) {
			echo '<option value="' . esc_attr( $k ) . '">' . esc_html( $v ) . '</option>';
		}
		echo '</select></label> <label>' . esc_html__( 'Name', 'doctorx-hardening' ) . ' <input type="text" name="name" size="18"></label><br>';
		if ( $alert ) {
			echo '<label>' . esc_html__( 'Email: to', 'doctorx-hardening' ) . ' <input type="text" name="to" size="30" placeholder="you@example.com"></label> ';
			echo '<label>' . esc_html__( 'Slack, Discord, Teams or webhook: address', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_url" size="30"></label> ';
			echo '<label>' . esc_html__( 'Telegram: bot token', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_bot_token" size="24"></label> ';
			echo '<label>' . esc_html__( 'chat id', 'doctorx-hardening' ) . ' <input type="text" name="chat_id" size="12"></label> ';
			echo '<label>' . esc_html__( 'Webhook: signing secret (optional)', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_signing_secret" size="20"></label>';
			return;
		}
		echo '<fieldset><legend>' . esc_html__( 'Syslog (this server or another)', 'doctorx-hardening' ) . '</legend><label>' . esc_html__( 'Server', 'doctorx-hardening' ) . ' <input type="text" name="host" size="20" placeholder="logs.example.com"></label> <label>' . esc_html__( 'Port', 'doctorx-hardening' ) . ' <input type="number" name="port" class="small-text" placeholder="514"></label> <label>' . esc_html__( 'Protocol', 'doctorx-hardening' ) . ' <select name="proto"><option value="udp">UDP</option><option value="tcp">TCP</option><option value="tls">TLS</option></select></label> <label>' . esc_html__( 'Facility', 'doctorx-hardening' ) . ' <select name="facility"><option>user</option><option>auth</option><option>daemon</option>';
		foreach ( range( 0, 7 ) as $i ) {
			echo '<option>local' . (int) $i . '</option>';
		}
		echo '</select></label> <label>' . esc_html__( 'App name', 'doctorx-hardening' ) . ' <input type="text" name="app" size="10" placeholder="wordpress"></label> <label>' . esc_html__( 'Token (optional)', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_token" size="20"></label></fieldset>';
		echo '<fieldset><legend>Datadog</legend><label>' . esc_html__( 'Site', 'doctorx-hardening' ) . ' <select name="region">';
		foreach ( array_keys( DoctorX_Hardening_Activity_Forward::datadog_sites() ) as $r ) {
			echo '<option>' . esc_html( $r ) . '</option>';
		}
		echo '</select></label> <label>' . esc_html__( 'API key', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_api_key" size="24"></label> <label>' . esc_html__( 'Service', 'doctorx-hardening' ) . ' <input type="text" name="service" size="12" placeholder="wordpress"></label> <label>' . esc_html__( 'Tags', 'doctorx-hardening' ) . ' <input type="text" name="tags" size="16" placeholder="env:prod"></label></fieldset>';
		echo '<fieldset><legend>' . esc_html__( 'Splunk or a webhook', 'doctorx-hardening' ) . '</legend><label>' . esc_html__( 'Splunk address', 'doctorx-hardening' ) . ' <input type="url" name="url" size="30" placeholder="https://splunk.example.com:8088"></label> <label>' . esc_html__( 'index', 'doctorx-hardening' ) . ' <input type="text" name="index" size="10"></label> <label>' . esc_html__( 'Webhook address', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_url" size="30"></label> <label>' . esc_html__( 'Signing secret (optional)', 'doctorx-hardening' ) . ' <input type="password" autocomplete="new-password" name="secret_signing_secret" size="20"></label></fieldset>';
	}

	private static function render_alerts( array $s ) {
		$st = DoctorX_Hardening_Activity_Alerts::status();
		?>
		<div class="drx-m-card" id="drx-m-alerts">
			<h2><?php esc_html_e( 'Alerts', 'doctorx-hardening' ); ?> <span class="description">(<?php echo esc_html( ! empty( $s['alerts'] ) ? __( 'on', 'doctorx-hardening' ) : __( 'off', 'doctorx-hardening' ) ); ?>)</span></h2>
			<h3><?php esc_html_e( 'Destinations', 'doctorx-hardening' ); ?></h3>
			<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Name', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Kind', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Last sent', 'doctorx-hardening' ); ?></th><th></th></tr></thead><tbody>
				<?php foreach ( (array) $s['alert_dest'] as $id => $d ) : ?>
					<tr><td><?php echo esc_html( isset( $d['name'] ) ? $d['name'] : $id ); ?><?php echo 'email' === $d['type'] && ! empty( $d['to'] ) ? '<br><small>' . esc_html( $d['to'] ) . '</small>' : ''; ?></td>
						<td><?php echo esc_html( isset( DoctorX_Hardening_Activity_Alerts::types()[ $d['type'] ] ) ? DoctorX_Hardening_Activity_Alerts::types()[ $d['type'] ] : $d['type'] ); ?></td>
						<td><?php echo esc_html( self::status_text( isset( $st[ $id ] ) ? (array) $st[ $id ] : array() ) ); ?></td>
						<td><?php self::small_button( 'test_alert_dest', $id, __( 'Send a test', 'doctorx-hardening' ) ); ?> <?php self::small_button( 'del_alert_dest', $id, __( 'Remove', 'doctorx-hardening' ), true ); ?></td></tr>
				<?php endforeach; ?>
				<?php if ( ! $s['alert_dest'] ) : ?><tr><td colspan="4"><?php esc_html_e( 'None yet.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
			</tbody></table>
			<details><summary><?php esc_html_e( 'Add a destination', 'doctorx-hardening' ); ?></summary>
				<?php self::form_open( 'add_alert_dest', 'drx-m-add-alert-dest' ); ?>
				<?php self::dest_fields( true ); ?>
				<p><button class="button"><?php esc_html_e( 'Add', 'doctorx-hardening' ); ?></button></p></form>
			</details>
			<h3><?php esc_html_e( 'Rules', 'doctorx-hardening' ); ?></h3>
			<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Rule', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Sends to', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'At most an hour', 'doctorx-hardening' ); ?></th><th></th></tr></thead><tbody>
				<?php foreach ( (array) $s['alert_rules'] as $id => $r ) : ?>
					<tr><td><?php echo esc_html( isset( $r['name'] ) ? $r['name'] : $id ); ?><?php echo empty( $r['on'] ) ? ' <em>(' . esc_html__( 'off', 'doctorx-hardening' ) . ')</em>' : ''; ?></td>
						<td><?php echo esc_html( implode( ', ', array_map( static function ( $did ) use ( $s ) { return isset( $s['alert_dest'][ $did ]['name'] ) ? $s['alert_dest'][ $did ]['name'] : $did; }, (array) ( isset( $r['dest'] ) ? $r['dest'] : array() ) ) ) ); ?></td>
						<td><?php echo esc_html( (string) ( isset( $r['max_hour'] ) ? (int) $r['max_hour'] : 20 ) ); ?></td>
						<td><?php self::small_button( 'toggle_rule', $id, empty( $r['on'] ) ? __( 'Switch on', 'doctorx-hardening' ) : __( 'Switch off', 'doctorx-hardening' ) ); ?> <?php self::small_button( 'del_rule', $id, __( 'Remove', 'doctorx-hardening' ), true ); ?></td></tr>
				<?php endforeach; ?>
				<?php if ( ! $s['alert_rules'] ) : ?><tr><td colspan="4"><?php esc_html_e( 'None yet.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
			</tbody></table>
			<details><summary><?php esc_html_e( 'Add a rule', 'doctorx-hardening' ); ?></summary>
				<?php self::form_open( 'add_rule', 'drx-m-add-rule' ); ?>
				<p><label><?php esc_html_e( 'Name', 'doctorx-hardening' ); ?> <input type="text" name="name" size="24"></label>
					<label><?php esc_html_e( 'A ready rule', 'doctorx-hardening' ); ?> <select name="preset"><option value=""><?php esc_html_e( 'None: my own conditions below', 'doctorx-hardening' ); ?></option>
						<?php foreach ( DoctorX_Hardening_Activity_Alerts::presets() as $k => $p ) : ?>
							<option value="<?php echo esc_attr( $k ); ?>"><?php echo esc_html( wp_html_excerpt( $p[0], 80, '…' ) ); ?></option>
						<?php endforeach; ?>
					</select></label></p>
				<p><label><?php esc_html_e( 'Kinds', 'doctorx-hardening' ); ?> <input type="text" name="loggers" size="24" placeholder="SimpleUserLogger"></label>
					<label><?php esc_html_e( 'Events', 'doctorx-hardening' ); ?> <input type="text" name="keys" size="28" placeholder="SimpleUserLogger:user_created"></label>
					<label><?php esc_html_e( 'At least this level', 'doctorx-hardening' ); ?> <select name="level"><option value=""><?php esc_html_e( 'Any', 'doctorx-hardening' ); ?></option>
						<?php foreach ( DoctorX_Hardening_Activity::levels() as $k => $v ) : ?><option value="<?php echo esc_attr( $k ); ?>"><?php echo esc_html( $v ); ?></option><?php endforeach; ?>
					</select></label>
					<label><?php esc_html_e( 'Done by', 'doctorx-hardening' ); ?> <select name="initiators[]"><option value=""><?php esc_html_e( 'Anybody', 'doctorx-hardening' ); ?></option>
						<?php foreach ( DoctorX_Hardening_Activity::initiators() as $k => $v ) : ?><option value="<?php echo esc_attr( $k ); ?>"><?php echo esc_html( $v ); ?></option><?php endforeach; ?>
					</select></label>
					<label><?php esc_html_e( 'Role of the person', 'doctorx-hardening' ); ?> <select name="roles[]"><option value=""><?php esc_html_e( 'Any', 'doctorx-hardening' ); ?></option>
						<?php foreach ( wp_roles()->role_names as $role => $name ) : ?><option value="<?php echo esc_attr( $role ); ?>"><?php echo esc_html( translate_user_role( $name ) ); ?></option><?php endforeach; ?>
					</select></label>
					<label><?php esc_html_e( 'User', 'doctorx-hardening' ); ?> <input type="text" name="user" size="10"></label>
					<label><?php esc_html_e( 'Post id', 'doctorx-hardening' ); ?> <input type="number" name="object_id" class="small-text"></label>
					<label><?php esc_html_e( 'Words', 'doctorx-hardening' ); ?> <input type="text" name="text" size="16"></label></p>
				<p><?php esc_html_e( 'Send to:', 'doctorx-hardening' ); ?>
					<?php foreach ( (array) $s['alert_dest'] as $id => $d ) : ?>
						<label><input type="checkbox" name="dest[]" value="<?php echo esc_attr( $id ); ?>" checked> <?php echo esc_html( isset( $d['name'] ) ? $d['name'] : $id ); ?></label>
					<?php endforeach; ?>
					<label><?php esc_html_e( 'At most', 'doctorx-hardening' ); ?> <input type="number" name="max_hour" value="20" min="1" class="small-text"> <?php esc_html_e( 'alerts an hour', 'doctorx-hardening' ); ?></label></p>
				<p class="description"><?php esc_html_e( 'A failed sign-in counted on an earlier event alerts again only at the 10th, 100th and 1,000th attempt.', 'doctorx-hardening' ); ?></p>
				<p><button class="button"><?php esc_html_e( 'Add the rule', 'doctorx-hardening' ); ?></button></p></form>
			</details>
		</div>
		<?php
	}

	private static function render_forward( array $s ) {
		$st = DoctorX_Hardening_Activity_Forward::status();
		?>
		<div class="drx-m-card" id="drx-m-forward">
			<h2><?php esc_html_e( 'Forwarding', 'doctorx-hardening' ); ?> <span class="description">(<?php echo esc_html( ! empty( $s['forward'] ) ? __( 'on', 'doctorx-hardening' ) : __( 'off', 'doctorx-hardening' ) ); ?>)</span></h2>
			<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Name', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Kind', 'doctorx-hardening' ); ?></th><th><?php esc_html_e( 'Sent', 'doctorx-hardening' ); ?></th><th></th></tr></thead><tbody>
				<?php foreach ( (array) $s['forward_dest'] as $id => $d ) : ?>
					<tr><td><?php echo esc_html( ! empty( $d['label'] ) ? $d['label'] : ( isset( $d['name'] ) ? $d['name'] : $id ) ); ?><?php echo empty( $d['on'] ) ? ' <em>(' . esc_html__( 'off', 'doctorx-hardening' ) . ')</em>' : ''; ?></td>
						<td><?php echo esc_html( isset( DoctorX_Hardening_Activity_Forward::types()[ $d['type'] ] ) ? DoctorX_Hardening_Activity_Forward::types()[ $d['type'] ] : $d['type'] ); ?></td>
						<td><?php
						$waiting = DoctorX_Hardening_Activity_Forward::waiting( (string) $id );
						echo esc_html( self::status_text( isset( $st[ $id ] ) ? (array) $st[ $id ] : array() ) . ( ! empty( $st[ $id ]['sent'] ) ? ' · ' . number_format_i18n( (int) $st[ $id ]['sent'] ) : '' ) );
						if ( $waiting ) {
							/* translators: %s: number of events */
							echo '<br><span class="drx-m-waiting">' . esc_html( sprintf( _n( '%s event waits to be sent (tried again by itself).', '%s events wait to be sent (tried again by itself).', $waiting, 'doctorx-hardening' ), number_format_i18n( $waiting ) ) ) . '</span>';
						}
						if ( ! empty( $st[ $id ]['dropped'] ) ) {
							/* translators: %s: number of events */
							echo '<br><span class="drx-m-dropped" style="color:#b32d2e">' . esc_html( sprintf( _n( '%s event could not be sent and was dropped (more waited than can be kept).', '%s events could not be sent and were dropped (more waited than can be kept).', (int) $st[ $id ]['dropped'], 'doctorx-hardening' ), number_format_i18n( (int) $st[ $id ]['dropped'] ) ) ) . '</span>';
						}
						?></td>
						<td><?php self::small_button( 'toggle_fwd', $id, empty( $d['on'] ) ? __( 'Switch on', 'doctorx-hardening' ) : __( 'Switch off', 'doctorx-hardening' ) ); ?> <?php self::small_button( 'test_fwd', $id, __( 'Send a test', 'doctorx-hardening' ) ); ?> <?php self::small_button( 'del_fwd', $id, __( 'Remove', 'doctorx-hardening' ), true ); ?></td></tr>
				<?php endforeach; ?>
				<?php if ( ! $s['forward_dest'] ) : ?><tr><td colspan="4"><?php esc_html_e( 'None yet.', 'doctorx-hardening' ); ?></td></tr><?php endif; ?>
			</tbody></table>
			<details><summary><?php esc_html_e( 'Add a destination', 'doctorx-hardening' ); ?></summary>
				<?php self::form_open( 'add_fwd', 'drx-m-add-fwd' ); ?>
				<?php self::dest_fields( false ); ?>
				<p><button class="button"><?php esc_html_e( 'Add', 'doctorx-hardening' ); ?></button></p></form>
			</details>
		</div>
		<?php
	}

	private static function render_backfill() {
		$done = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'backfilled' );
		?>
		<div class="drx-m-card" id="drx-m-backfill">
			<h2><?php esc_html_e( 'Backfill', 'doctorx-hardening' ); ?></h2>
			<?php if ( is_array( $done ) ) : ?>
				<div class="notice notice-success inline"><p>
					<?php
					echo esc_html(
						isset( $done['removed'] )
							/* translators: %s: number */
							? sprintf( __( 'Removed %s backfilled events.', 'doctorx-hardening' ), number_format_i18n( (int) $done['removed'] ) )
							/* translators: 1: number, 2: number */
							: sprintf( __( 'Made %1$s post and media events and %2$s user events.', 'doctorx-hardening' ), number_format_i18n( (int) $done['posts'] ), number_format_i18n( (int) $done['users'] ) ) . ( ! empty( $done['more'] ) ? ' ' . __( 'There is more: press Backfill again to go on (what is done is not done twice).', 'doctorx-hardening' ) : '' )
					);
					?>
				</p></div>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'Make events from what is already on the website: posts, pages and media ("created", and "updated" when changed later) and users ("created"), each dated when it happened. What already has such an event is left alone.', 'doctorx-hardening' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" id="drx-m-backfill-form"><input type="hidden" name="action" value="drxh_activity_backfill">
				<?php wp_nonce_field( 'drxh_activity_backfill' ); ?>
				<div class="drx-m-grid">
					<?php foreach ( get_post_types( array( 'public' => true ), 'objects' ) as $pt ) : ?>
						<label><input type="checkbox" name="types[]" value="<?php echo esc_attr( $pt->name ); ?>" <?php checked( in_array( $pt->name, array( 'post', 'page' ), true ) ); ?>> <?php echo esc_html( $pt->labels->name ); ?></label>
					<?php endforeach; ?>
					<label><input type="checkbox" name="users" value="1" checked> <?php esc_html_e( 'Users', 'doctorx-hardening' ); ?></label>
				</div>
				<p><label><?php esc_html_e( 'From', 'doctorx-hardening' ); ?> <input type="date" name="from"></label> <label><?php esc_html_e( 'To', 'doctorx-hardening' ); ?> <input type="date" name="to"></label>
					<label><?php esc_html_e( 'At most of each', 'doctorx-hardening' ); ?> <input type="number" name="limit" min="0" value="0" class="small-text"> <?php esc_html_e( '(0: all)', 'doctorx-hardening' ); ?></label>
					<button class="button"><?php esc_html_e( 'Backfill', 'doctorx-hardening' ); ?></button>
					<button class="button button-link-delete" name="remove" value="1"<?php echo DoctorX_Hardening_Admin::ask_first( __( 'Remove every event backfill made?', 'doctorx-hardening' ), __( 'Remove backfilled events', 'doctorx-hardening' ), 'click' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped there. ?>><?php esc_html_e( 'Remove backfilled events', 'doctorx-hardening' ); ?></button></p>
			</form>
		</div>
		<?php
	}

	private static function render_preview( array $s ) {
		?>
		<div class="drx-m-card" id="drx-m-preview">
			<h2><?php esc_html_e( 'The weekly email: preview', 'doctorx-hardening' ); ?></h2>
			<details><summary><?php esc_html_e( 'Show what it would say now', 'doctorx-hardening' ); ?></summary>
				<pre style="white-space:pre-wrap;max-width:900px"><?php echo esc_html( implode( "\n", DoctorX_Hardening_Activity_Extras::report_lines() ) ); ?></pre>
			</details>
			<?php self::form_open( 'report_test' ); ?>
			<p><button class="button"><?php esc_html_e( 'Send it to me now', 'doctorx-hardening' ); ?></button></p></form>
		</div>
		<?php
	}
}
