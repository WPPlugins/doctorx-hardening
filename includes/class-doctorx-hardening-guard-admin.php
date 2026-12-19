<?php
/**
 * Settings → Hardening → "Sign-in and server": the sign-in guard, the hidden door, the probe ban, Cloudflare and
 * the server rules. Every form posts to admin-post.php with its own nonce and needs manage_options.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

// This screen shows the Wordfence import box and links the Sign-in extras and Firewall tabs, wherever it is loaded from.
require_once __DIR__ . '/class-doctorx-hardening-login-admin.php';
require_once __DIR__ . '/class-doctorx-hardening-firewall-admin.php';

final class DoctorX_Hardening_Guard_Admin {

	const TAB = 'guard';

	public static function init() {
		foreach ( array( 'save', 'lift', 'unban', 'cf_token', 'cf_preview', 'cf_apply', 'cf_undo', 'cf_copy', 'cf_bans', 'rules_dl', 'cf_office', 'cf_office_apply', 'lines_done', 'cf_stale', 'cf_stale_apply', 'cf_ranges' ) as $do ) {
			add_action( 'admin_post_drxh_guard_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
		add_action( 'admin_notices', array( __CLASS__, 'way_back_notice' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
	}

	/** The tab's stylesheet, on Settings > Hardening only. */
	public static function assets( $hook ) {
		if ( 'settings_page_' . DoctorX_Hardening_Admin::SLUG === $hook ) {
			wp_enqueue_style( 'drxh-guard-admin', plugins_url( 'assets/guard-admin.css', DOCTORX_HARDENING_DIR . 'doctorx-hardening.php' ), array(), DOCTORX_HARDENING_VERSION );
		}
	}

	public static function url( $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => DoctorX_Hardening_Admin::SLUG, 'tab' => self::TAB ), $args ), admin_url( 'options-general.php' ) );
	}

	/** While a wp-config way back is in place, every administrator is reminded that it is not a setting to keep. */
	public static function way_back_notice() {
		if ( ! current_user_can( 'manage_options' ) || ! DoctorX_Hardening_Guard::on( 'lockout' ) && ! DoctorX_Hardening_Guard::on( 'door' ) || ! DoctorX_Hardening_Admin::notice_screen() || DoctorX_Hardening_Admin::hidden( 'way_back' ) ) {
			return; // On this plugin's own screens only, until hidden.
		}
		$lines = array();
		if ( DoctorX_Hardening_Guard::on( 'lockout' ) && defined( 'DOCTORX_HARDENING_NO_LOCKOUT' ) && DOCTORX_HARDENING_NO_LOCKOUT ) {
			$lines[] = __( 'The password-guess lockout is switched on, but the line DOCTORX_HARDENING_NO_LOCKOUT in wp-config.php keeps it from working. Take the line out once you are back in.', 'doctorx-hardening' );
		}
		if ( DoctorX_Hardening_Guard::on( 'door' ) && defined( 'DOCTORX_HARDENING_NO_DOOR' ) && DOCTORX_HARDENING_NO_DOOR ) {
			$lines[] = __( 'The hidden sign-in door is switched on, but the line DOCTORX_HARDENING_NO_DOOR in wp-config.php keeps it open at wp-login.php. Take the line out once you are back in.', 'doctorx-hardening' );
		}
		foreach ( $lines as $l ) {
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( $l ) . DoctorX_Hardening_Admin::hide_link( 'way_back' ) . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hide_link() escapes its own parts.
		}
	}

	/* ------------------------------------------------------------------ handlers */

	/** @var string The form whose nonce guard() checked in this request ('' until then). */
	private static $doing = '';

	private static function guard( $do ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_guard_' . $do );
		self::$doing = (string) $do;
	}

	/**
	 * May this person change the parts that reach past this one site (host names on the trusted list, the trusted
	 * addresses on every Cloudflare zone)? manage_options, and on a multisite network a network administrator.
	 *
	 * @return bool
	 */
	public static function may_reach() {
		return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
	}

	/** guard() for those parts: refused unless may_reach(). */
	private static function guard_reach( $do ) {
		self::guard( $do );
		if ( ! self::may_reach() ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
	}

	private static function back( $msg, $state = 'success', $anchor = '' ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'guard_msg', array( 'msg' => (string) $msg, 'state' => (string) $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url() . ( '' !== $anchor ? '#' . $anchor : '' ) );
		exit;
	}

	/**
	 * A posted value, sanitized as it is read (lines kept: the address lists are one per line). Each field is then
	 * checked for what it must be (addresses, a token, a date, a role, a slug) where it is used.
	 *
	 * @param string $key     Field name.
	 * @param mixed  $default When it was not posted.
	 * @return mixed
	 */
	private static function post( $key, $default = '' ) {
		// Only the form whose nonce and capability guard() checked: its nonce is checked here again, so nothing is
		// ever read from a request that did not come from that form.
		if ( '' === self::$doing || ! isset( $_POST[ $key ], $_REQUEST['_wpnonce'] ) || ! current_user_can( 'manage_options' ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'drxh_guard_' . self::$doing ) ) {
			return $default;
		}
		if ( is_array( $_POST[ $key ] ) ) {
			return map_deep( wp_unslash( $_POST[ $key ] ), 'sanitize_text_field' );
		}
		return sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) );
	}

	/**
	 * Clean a list of addresses and ranges: what cannot be read is left out (and said). With $names, a host name is kept
	 * too (the trusted list: see DoctorX_Hardening_Trusted_Names).
	 */
	public static function clean_list( $raw, &$dropped = array(), $names = false ) {
		$keep = array();
		foreach ( preg_split( '/[\s,]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY ) as $item ) {
			$parts = explode( '/', $item, 2 );
			$max   = false !== strpos( $parts[0], ':' ) ? 128 : 32;
			$min   = false !== strpos( $parts[0], ':' ) && false === strpos( DoctorX_Hardening_Guard::plain( $parts[0] ), ':' ) ? 96 : 0; // ::ffff:198.51.100.0 takes /96 to /128.
			if ( false !== filter_var( $parts[0], FILTER_VALIDATE_IP ) && ( ! isset( $parts[1] ) || ( ctype_digit( $parts[1] ) && (int) $parts[1] <= $max && (int) $parts[1] >= $min ) ) ) {
				$keep[] = $item;
			} elseif ( $names && DoctorX_Hardening_Trusted_Names::is_name( $item ) ) {
				$keep[] = strtolower( $item );
			} else {
				$dropped[] = $item;
			}
		}
		return implode( "\n", array_unique( $keep ) );
	}

	/**
	 * Two-step sign-in on the website itself: the panel for clients and the wall for people who must use an
	 * authenticator app. Each is off until ticked.
	 *
	 * @param array $s Settings.
	 */
	private static function front_rows( array $s ) {
		echo '<h2 id="drx-front-app">' . esc_html__( 'Two-step sign-in on the website', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Panel', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'front_panel', $s['front_panel'], __( 'Let signed-in clients set up an authenticator app on the website', 'doctorx-hardening' ), __( 'Put the shortcode [doctorx_hardening_two_step] on a page. Clients use the same app codes and backup codes as the dashboard screen.', 'doctorx-hardening' ) );
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Wall', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'front_wall', $s['front_wall'], __( 'Ask people who must use an authenticator app on every page of the website', 'doctorx-hardening' ), __( 'Until they have set it up, every page of the website shows the set-up panel. After that, a code from the app once per sign-in, also after signing in with an emailed code or another way. Tick "Must use an authenticator app" on a person\'s profile, or choose roles below.', 'doctorx-hardening' ) );
		echo '<fieldset><legend>' . esc_html__( 'Also required for these roles:', 'doctorx-hardening' ) . '</legend>';
		foreach ( wp_roles()->roles as $key => $role ) {
			echo '<label style="display:inline-block;margin-right:1em"><input type="checkbox" name="nocell_roles[]" value="' . esc_attr( $key ) . '" ' . checked( in_array( $key, $s['nocell_roles'], true ), true, false ) . '> ' . esc_html( translate_user_role( $role['name'] ) ) . '</label>';
		}
		echo '</fieldset><p class="description">' . esc_html__( 'A person with a mobile number on file is not asked (another plugin can say so through the filter doctorx_hardening_mobile_on_file). Administrators are asked only when their own profile says so.', 'doctorx-hardening' ) . '</p>';
		if ( ! DoctorX_Hardening::is_on( 'two_step' ) ) {
			echo '<p><strong>' . esc_html__( '"Offer two-step sign-in" is off on the first tab, so nothing is shown on the website while it is off.', 'doctorx-hardening' ) . '</strong></p>';
		}
		echo '</td></tr></table>';
	}

	public static function do_save() {
		self::guard( 'save' );
		$old  = DoctorX_Hardening_Guard::settings();
		$new  = array();
		$said = array();
		$warn = false;
		foreach ( array( 'lockout', 'lock_names', 'one_message', 'no_app_passwords', 'no_xmlrpc', 'no_embed_author', 'hide_version', 'require_2fa', 'mail_code', 'door', 'probe_ban', 'cf_purge', 'real_ip', 'proxy_cf', 'any404', 'cf_bans_auto', 'wave_watch', 'wave_mail', 'cf_apo', 'front_panel', 'front_wall' ) as $k ) {
			$new[ $k ] = '' !== (string) self::post( $k ) ? 1 : 0;
		}
		foreach ( array( 'lock_fails', 'lock_hours', 'lock_days', 'soft_minutes', 'probe_hits', 'probe_days', 'any404_hits', 'wave_ips' ) as $k ) {
			$new[ $k ] = (int) self::post( $k, $old[ $k ] );
		}
		$dropped         = array();
		$new['trusted']  = self::clean_list( self::post( 'trusted' ), $dropped, true );
		$names_before    = DoctorX_Hardening_Trusted_Names::names_in( (string) $old['trusted'] );
		$names_now       = DoctorX_Hardening_Trusted_Names::names_in( $new['trusted'] );
		if ( $names_now !== $names_before && ! self::may_reach() ) {
			// On a network, only a network administrator adds or takes away a name: the names that were there stay.
			$plain          = array_filter(
				preg_split( '/[\s,]+/', $new['trusted'], -1, PREG_SPLIT_NO_EMPTY ),
				static function ( $i ) {
					return ! DoctorX_Hardening_Trusted_Names::is_name( $i );
				}
			);
			$new['trusted'] = implode( "\n", array_unique( array_merge( $plain, $names_before ) ) );
			$names_now      = $names_before;
			$warn           = true;
			$said[]         = __( 'Host names on the trusted list were not changed: on a network only a network administrator adds or takes them away.', 'doctorx-hardening' );
		}
		if ( count( array_filter( preg_split( '/[\s,]+/', $new['trusted'], -1, PREG_SPLIT_NO_EMPTY ), array( 'DoctorX_Hardening_Trusted_Names', 'is_name' ) ) ) > DoctorX_Hardening_Trusted_Names::MAX ) {
			$warn = true;
			/* translators: %d: how many names */
			$said[] = sprintf( __( 'Only the first %d host names on the trusted list are looked up.', 'doctorx-hardening' ), DoctorX_Hardening_Trusted_Names::MAX );
		}
		$new['proxies']  = self::clean_list( self::post( 'proxies' ), $dropped );
		if ( $dropped ) {
			$warn = true;
			/* translators: %s: what could not be read */
			$said[] = sprintf( __( 'Left out, not an address or a range: %s.', 'doctorx-hardening' ), implode( ', ', array_map( 'sanitize_text_field', array_slice( $dropped, 0, 10 ) ) ) );
		}
		$header              = sanitize_text_field( (string) self::post( 'proxy_header' ) );
		$new['proxy_header'] = in_array( $header, array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ), true ) ? $header : '';
		if ( '' !== $new['proxy_header'] && '' === $new['proxies'] ) {
			$warn = true;
			$said[] = __( 'A proxy header is believed only from the proxy\'s own addresses: until you list them, the header is not read.', 'doctorx-hardening' );
		}
		$roles = array_map( 'sanitize_key', (array) self::post( 'require_roles', array() ) );
		$new['require_roles'] = array_values( array_intersect( $roles, array_keys( wp_roles()->roles ) ) );
		$nocell               = array_map( 'sanitize_key', (array) self::post( 'nocell_roles', array() ) );
		$new['nocell_roles']  = array_values( array_intersect( $nocell, array_keys( wp_roles()->roles ) ) );
		$from = sanitize_text_field( (string) self::post( 'require_from' ) );
		$new['require_from'] = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $from ) ? $from : '';
		if ( $new['require_2fa'] && ! $new['require_roles'] ) {
			$new['require_2fa'] = 0;
			$warn = true;
			$said[] = __( 'Two-step sign-in was not made required: choose at least one role.', 'doctorx-hardening' );
		}
		// The hidden door: a new address must be usable, and is told to the administration address.
		$slug = strtolower( sanitize_title( (string) self::post( 'door_slug' ) ) );
		if ( $new['door'] || '' !== $slug ) {
			$problem = '' === $slug ? __( 'Choose the address of the door first.', 'doctorx-hardening' ) : DoctorX_Hardening_Door::slug_problem( $slug );
			if ( '' !== $problem ) {
				$new['door']      = $old['door'] && '' === DoctorX_Hardening_Door::slug_problem( (string) $old['door_slug'] ) ? 1 : 0;
				$new['door_slug'] = (string) $old['door_slug'];
				$warn = true;
				$said[]           = __( 'The hidden door was not changed:', 'doctorx-hardening' ) . ' ' . $problem;
			} elseif ( $new['door'] && ! $old['door'] && '' === (string) self::post( 'door_written' ) ) {
				$new['door']      = 0;
				$new['door_slug'] = $slug;
				$warn = true;
				$said[]           = __( 'The hidden door was not switched on: tick "I have written the new address down" first.', 'doctorx-hardening' );
			} else {
				$new['door_slug'] = $slug;
			}
		}
		if ( is_multisite() ) {
			$new['door'] = 0;
		}
		DoctorX_Hardening_Guard::save( $new );
		$now = DoctorX_Hardening_Guard::settings();
		if ( $names_before || $names_now ) {
			DoctorX_Hardening_Trusted_Names::saved(); // Looked up now, so the screen shows what each name points to.
		}
		if ( $now['door'] && ( ! $old['door'] || $old['door_slug'] !== $now['door_slug'] ) ) {
			$told = DoctorX_Hardening_Door::tell_owner( $now['door_slug'] );
			/* translators: %s: the new sign-in address */
			$said[] = sprintf( __( 'The sign-in page now answers at %s. Bookmark it.', 'doctorx-hardening' ), home_url( '/' . $now['door_slug'] . '/' ) ) . ' ' . ( $told ? __( 'The address was sent to the site\'s administration email address too.', 'doctorx-hardening' ) : __( 'It could NOT be emailed to the administration address: write it down now.', 'doctorx-hardening' ) );
			$warn   = $warn || ! $told;
		}
		DoctorX_Hardening_Guard::saved( $old, $now );
		array_unshift( $said, __( 'Saved.', 'doctorx-hardening' ) );
		self::back( implode( ' ', $said ), $warn ? 'warning' : 'success' );
	}

	/** The owner pressed "Update Cloudflare's list": the only time Cloudflare's lists are fetched (0.13.0). */
	public static function do_cf_ranges() {
		self::guard( 'cf_ranges' );
		$got = DoctorX_Hardening_Guard::update_cf_ranges();
		/* translators: %d: number of address ranges */
		self::back( is_wp_error( $got ) ? $got->get_error_message() : sprintf( __( 'Cloudflare\'s list was updated: %d address ranges.', 'doctorx-hardening' ), count( DoctorX_Hardening_Guard::cf_ranges() ) ), is_wp_error( $got ) ? 'warning' : 'success', 'drx-g-real-ip' );
	}

	public static function do_lift() {
		self::guard( 'lift' );
		$ip = sanitize_text_field( (string) self::post( 'ip' ) );
		$n  = DoctorX_Hardening_Guard::lift( 'all' === $ip ? '' : $ip );
		if ( 'all' !== $ip ) {
			DoctorX_Hardening_Probe_Ban::lift( $ip ); // A lifted address can open the site again too.
		}
		/* translators: %d: number of addresses */
		self::back( sprintf( _n( '%d pause lifted.', '%d pauses lifted.', $n, 'doctorx-hardening' ), $n ), 'success', 'drx-paused' );
	}

	public static function do_unban() {
		self::guard( 'unban' );
		$ip = sanitize_text_field( (string) self::post( 'ip' ) );
		$n  = DoctorX_Hardening_Probe_Ban::lift( 'all' === $ip ? '' : $ip );
		/* translators: %d: number of addresses */
		self::back( sprintf( _n( '%d ban lifted.', '%d bans lifted.', $n, 'doctorx-hardening' ), $n ), 'success', 'drx-bans' );
	}

	public static function do_cf_token() {
		self::guard( 'cf_token' );
		if ( '' !== (string) self::post( 'forget' ) ) {
			DoctorX_Hardening_Cloudflare::set_token( '' );
			self::back( __( 'The Cloudflare token was forgotten, with the undo points kept for it.', 'doctorx-hardening' ), 'success', 'drx-cf' );
		}
		$token = trim( (string) self::post( 'token' ) );
		if ( ! preg_match( '/^[A-Za-z0-9_\-]{30,200}$/', $token ) ) {
			self::back( __( 'That does not look like a Cloudflare API token (letters, digits, dashes and underscores). Nothing was saved.', 'doctorx-hardening' ), 'error', 'drx-cf' );
		}
		DoctorX_Hardening_Cloudflare::set_token( $token );
		$zones = DoctorX_Hardening_Cloudflare::zones( true );
		if ( is_wp_error( $zones ) ) {
			/* translators: %s: Cloudflare's answer */
			self::back( sprintf( __( 'Saved, but Cloudflare did not list any zone for it: %s', 'doctorx-hardening' ), $zones->get_error_message() ), 'warning', 'drx-cf' );
		}
		/* translators: %d: number of zones */
		self::back( sprintf( _n( 'Saved and sealed. The token sees %d zone.', 'Saved and sealed. The token sees %d zones.', count( $zones ), 'doctorx-hardening' ), count( $zones ) ), 'success', 'drx-cf' );
	}

	/** The zone and choices of a Cloudflare form. */
	private static function cf_choice() {
		$zones = DoctorX_Hardening_Cloudflare::zones();
		$zones = is_wp_error( $zones ) ? array() : $zones;
		$zone  = sanitize_text_field( (string) self::post( 'zone' ) );
		if ( ! in_array( $zone, $zones, true ) ) {
			self::back( __( 'Choose one of the zones the token sees.', 'doctorx-hardening' ), 'error', 'drx-cf' );
		}
		$name  = (string) array_search( $zone, $zones, true );
		$hosts = array();
		foreach ( preg_split( '/[\s,]+/', strtolower( (string) self::post( 'hosts' ) ), -1, PREG_SPLIT_NO_EMPTY ) as $h ) {
			if ( preg_match( '/^[a-z0-9.-]+$/', $h ) && ( $h === $name || substr( $h, -strlen( '.' . $name ) ) === '.' . $name ) ) {
				$hosts[] = $h;
			}
		}
		if ( ! $hosts ) {
			$hosts = array( $name, 'www.' . $name );
		}
		return array(
			'zone' => $zone,
			'opt'  => array(
				'hosts'  => array_values( array_unique( $hosts ) ),
				'xmlrpc' => '' !== (string) self::post( 'xmlrpc' ),
				'probe2' => '' !== (string) self::post( 'probe2' ),
				'rate'   => '' !== (string) self::post( 'rate' ),
			),
		);
	}

	private static function cf_keep( array $c, $preview ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'cf', array( 'zone' => $c['zone'], 'opt' => $c['opt'], 'preview' => $preview ), 15 * MINUTE_IN_SECONDS );
	}

	public static function do_cf_preview() {
		self::guard( 'cf_preview' );
		$c = self::cf_choice();
		$p = DoctorX_Hardening_Cloudflare::preview( $c['zone'], $c['opt'] );
		if ( is_wp_error( $p ) ) {
			/* translators: %s: Cloudflare's answer */
			self::back( sprintf( __( 'Cloudflare could not be read: %s', 'doctorx-hardening' ), $p->get_error_message() ), 'error', 'drx-cf' );
		}
		self::cf_keep( $c, $p );
		self::back( __( 'Here is what Apply would change. Nothing was changed yet.', 'doctorx-hardening' ), 'info', 'drx-cf-preview' );
	}

	public static function do_cf_apply() {
		self::guard( 'cf_apply' );
		$kept = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf' );
		if ( ! is_array( $kept ) || empty( $kept['preview']['digest'] ) ) {
			self::back( __( 'Press Preview first.', 'doctorx-hardening' ), 'error', 'drx-cf' );
		}
		$r = DoctorX_Hardening_Cloudflare::apply( $kept['zone'], $kept['opt'], (string) self::post( 'digest' ) );
		if ( is_wp_error( $r ) ) {
			$p = DoctorX_Hardening_Cloudflare::preview( $kept['zone'], $kept['opt'] );
			self::cf_keep( array( 'zone' => $kept['zone'], 'opt' => $kept['opt'] ), is_wp_error( $p ) ? array() : $p );
			self::back( $r->get_error_message(), 'error', 'drx-cf-preview' );
		}
		DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'cf' );
		$msg = $r['done'] ? sprintf( /* translators: %s: rule titles */ __( 'Applied: %s.', 'doctorx-hardening' ), implode( '; ', $r['done'] ) ) : __( 'Nothing needed changing.', 'doctorx-hardening' );
		if ( $r['failed'] ) {
			$msg .= ' ' . sprintf( /* translators: %s: rule titles and Cloudflare's answers */ __( 'Not applied: %s. "Undo" takes back what was applied.', 'doctorx-hardening' ), implode( '; ', $r['failed'] ) );
		}
		self::back( $msg, $r['failed'] ? 'warning' : 'success', 'drx-cf' );
	}

	public static function do_cf_undo() {
		self::guard( 'cf_undo' );
		$zones = DoctorX_Hardening_Cloudflare::zones();
		$zone  = sanitize_text_field( (string) self::post( 'zone' ) );
		if ( is_wp_error( $zones ) || ! in_array( $zone, $zones, true ) ) {
			self::back( __( 'Choose one of the zones the token sees.', 'doctorx-hardening' ), 'error', 'drx-cf' );
		}
		$r = DoctorX_Hardening_Cloudflare::undo( $zone );
		if ( is_wp_error( $r ) ) {
			self::back( $r->get_error_message(), 'error', 'drx-cf' );
		}
		self::back( $r['failed'] ? sprintf( /* translators: %s: what failed */ __( 'Undo did not finish: %s. Press Undo again.', 'doctorx-hardening' ), implode( '; ', $r['failed'] ) ) : __( 'Taken back: the DoctorX rules of the last change are as they were before it. Rules added or changed in Cloudflare\'s dashboard since were left alone.', 'doctorx-hardening' ), $r['failed'] ? 'error' : 'success', 'drx-cf' );
	}

	public static function do_cf_copy() {
		self::guard( 'cf_copy' );
		$zones = DoctorX_Hardening_Cloudflare::zones();
		$from  = sanitize_text_field( (string) self::post( 'from' ) );
		$to    = sanitize_text_field( (string) self::post( 'to' ) );
		if ( is_wp_error( $zones ) || ! in_array( $from, $zones, true ) || ! in_array( $to, $zones, true ) || $from === $to ) {
			self::back( __( 'Choose two different zones the token sees.', 'doctorx-hardening' ), 'error', 'drx-cf-copy' );
		}
		$apply = '' !== (string) self::post( 'apply' );
		$r     = DoctorX_Hardening_Cloudflare::copy( $from, $to, $apply );
		if ( is_wp_error( $r ) ) {
			self::back( $r->get_error_message(), 'error', 'drx-cf-copy' );
		}
		if ( ! $r['add'] ) {
			self::back( __( 'The second zone has every DoctorX rule of the first already.', 'doctorx-hardening' ), 'success', 'drx-cf-copy' );
		}
		if ( ! $apply ) {
			/* translators: %s: rule titles */
			self::back( sprintf( __( 'Copying would add: %s. Tick "Copy them now" and press the button again to do it.', 'doctorx-hardening' ), implode( '; ', $r['add'] ) ), 'info', 'drx-cf-copy' );
		}
		self::back( $r['failed'] ? sprintf( /* translators: %s: error */ __( 'Not copied: %s', 'doctorx-hardening' ), implode( '; ', $r['failed'] ) ) : sprintf( /* translators: %s: titles */ __( 'Copied: %s. "Undo" on that zone removes them again.', 'doctorx-hardening' ), implode( '; ', $r['done'] ) ), $r['failed'] ? 'error' : 'success', 'drx-cf-copy' );
	}

	public static function do_cf_bans() {
		self::guard( 'cf_bans' );
		$apply = '' !== (string) self::post( 'apply' );
		$r     = DoctorX_Hardening_Cloudflare::sync_bans( $apply );
		if ( is_wp_error( $r ) ) {
			self::back( $r->get_error_message(), 'error', 'drx-bans' );
		}
		/* translators: 1: addresses to add, 2: addresses to take away */
		$what = sprintf( __( 'To add at Cloudflare: %1$s. To take away (their ban ended): %2$s.', 'doctorx-hardening' ), $r['add'] ? implode( ', ', $r['add'] ) : '-', $r['remove'] ? implode( ', ', $r['remove'] ) : '-' );
		if ( ! $apply ) {
			self::back( $what . ' ' . __( 'Tick "Send them now" and press the button again to do it.', 'doctorx-hardening' ), 'info', 'drx-bans' );
		}
		/* translators: %d: number of changes */
		self::back( sprintf( __( 'Cloudflare: %d changes made.', 'doctorx-hardening' ), $r['done'] ) . ( $r['failed'] ? ' ' . implode( '; ', $r['failed'] ) : '' ), $r['failed'] ? 'warning' : 'success', 'drx-bans' );
	}

	/** Keep the ticked zones and the follow box, then show the difference on each ticked zone. */
	public static function do_cf_office() {
		self::guard_reach( 'cf_office' );
		$zones = DoctorX_Hardening_Cloudflare::zones();
		if ( is_wp_error( $zones ) || ! $zones ) {
			self::back( __( 'The token sees no zone.', 'doctorx-hardening' ), 'error', 'drx-cf-office' );
		}
		$ticked = array_values( array_intersect( $zones, array_map( 'sanitize_text_field', (array) self::post( 'office_zones', array() ) ) ) );
		DoctorX_Hardening_Cloudflare::set_office( $ticked, '' !== (string) self::post( 'office_follow' ) );
		DoctorX_Hardening_Cloudflare::first_read();
		DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'cf_office' );
		if ( ! $ticked ) {
			self::back( __( 'Saved. No zone is ticked, so nothing is sent to Cloudflare.', 'doctorx-hardening' ), 'success', 'drx-cf-office' );
		}
		$p = DoctorX_Hardening_Cloudflare::office_preview( $ticked );
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'cf_office', array( 'zones' => $ticked, 'preview' => $p ), 15 * MINUTE_IN_SECONDS );
		self::back( __( 'Saved. Here is what Apply would change on each ticked zone. Nothing was changed yet.', 'doctorx-hardening' ), 'info', 'drx-cf-office' );
	}

	/** The difference that takes the old addresses of the trusted names out of the DoctorX rules (nothing is changed yet). */
	public static function do_cf_stale() {
		self::guard_reach( 'cf_stale' );
		if ( ! DoctorX_Hardening_Cloudflare::stale() ) {
			self::back( __( 'No DoctorX rule holds an old address now.', 'doctorx-hardening' ), 'success', 'drx-cf' );
		}
		$p = DoctorX_Hardening_Cloudflare::stale_preview();
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'cf_stale', array( 'preview' => $p ), 15 * MINUTE_IN_SECONDS );
		self::back( __( 'Here is what Apply would change in the DoctorX rules. Nothing was changed yet.', 'doctorx-hardening' ), 'info', 'drx-cf-stale' );
	}

	/** Take the old addresses out of the DoctorX rules, as the preview showed it. */
	public static function do_cf_stale_apply() {
		self::guard_reach( 'cf_stale_apply' );
		$kept = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf_stale' );
		if ( ! is_array( $kept ) || empty( $kept['preview']['digest'] ) ) {
			self::back( __( 'Press Preview first.', 'doctorx-hardening' ), 'error', 'drx-cf-stale' );
		}
		$r = DoctorX_Hardening_Cloudflare::stale_apply( (string) self::post( 'digest' ) );
		if ( is_wp_error( $r ) ) {
			DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'cf_stale', array( 'preview' => DoctorX_Hardening_Cloudflare::stale_preview() ), 15 * MINUTE_IN_SECONDS );
			self::back( $r->get_error_message(), 'error', 'drx-cf-stale' );
		}
		DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'cf_stale' );
		$zones = DoctorX_Hardening_Cloudflare::zones();
		$names = is_wp_error( $zones ) ? array() : array_flip( $zones );
		$done  = array();
		foreach ( $r['done'] as $zid => $titles ) {
			$done[] = ( $names[ $zid ] ?? $zid ) . ' (' . implode( ' + ', $titles ) . ')';
		}
		$failed = array();
		foreach ( $r['failed'] as $zid => $why ) {
			$failed[] = ( $names[ $zid ] ?? $zid ) . ': ' . $why;
		}
		$msg = __( 'Nothing needed changing.', 'doctorx-hardening' );
		if ( $done ) {
			/* translators: %s: zone names */
			$msg = sprintf( __( 'Applied on: %s.', 'doctorx-hardening' ), implode( ', ', $done ) );
		}
		if ( $failed ) {
			$msg .= ' ' . sprintf( /* translators: %s: zone names and Cloudflare's answers */ __( 'Not applied: %s. "Undo" on a zone takes back what was applied there.', 'doctorx-hardening' ), implode( ', ', $failed ) );
		}
		self::back( $msg, $failed ? 'warning' : 'success', 'drx-cf' );
	}

	/** Apply the trusted-address rule on the ticked zones, as the preview showed it. */
	public static function do_cf_office_apply() {
		self::guard_reach( 'cf_office_apply' );
		$kept = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf_office' );
		if ( ! is_array( $kept ) || empty( $kept['preview']['digest'] ) ) {
			self::back( __( 'Press "Save and preview" first.', 'doctorx-hardening' ), 'error', 'drx-cf-office' );
		}
		$r = DoctorX_Hardening_Cloudflare::office_apply( (array) $kept['zones'], (string) self::post( 'digest' ) );
		if ( is_wp_error( $r ) ) {
			$ticked = DoctorX_Hardening_Cloudflare::office_zones(); // The new preview shows the zones ticked now.
			$p      = DoctorX_Hardening_Cloudflare::office_preview( $ticked );
			DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'cf_office', array( 'zones' => $ticked, 'preview' => $p ), 15 * MINUTE_IN_SECONDS );
			self::back( $r->get_error_message(), 'error', 'drx-cf-office' );
		}
		DoctorX_Hardening_Hold::drop_for( get_current_user_id(), 'cf_office' );
		$zones = DoctorX_Hardening_Cloudflare::zones();
		$names = is_wp_error( $zones ) ? array() : array_flip( $zones );
		$done  = array();
		foreach ( $r['done'] as $zid => $what ) {
			$done[] = ( $names[ $zid ] ?? $zid ) . ' (' . $what . ')';
		}
		$failed = array();
		foreach ( $r['failed'] as $zid => $why ) {
			$failed[] = ( $names[ $zid ] ?? $zid ) . ': ' . $why;
		}
		$msg = __( 'Nothing needed changing.', 'doctorx-hardening' );
		if ( $done ) {
			/* translators: %s: zone names */
			$msg = sprintf( __( 'Applied on: %s.', 'doctorx-hardening' ), implode( ', ', $done ) );
		}
		if ( $failed ) {
			$msg .= ' ' . sprintf( /* translators: %s: zone names and Cloudflare's answers */ __( 'Not applied: %s. "Undo" on a zone takes back what was applied there.', 'doctorx-hardening' ), implode( '; ', $failed ) );
		}
		self::back( $msg, $failed ? 'warning' : 'success', 'drx-cf-office' );
	}

	/** Download one of the generated files. */
	public static function do_rules_dl() {
		self::guard( 'rules_dl' );
		DoctorX_Hardening_Trusted_Names::lines_copied(); // The addresses of trusted names in these lines are noted (nothing without a name).
		$pick  = array_intersect( array_map( 'sanitize_key', (array) self::post( 'pieces', array() ) ), array_keys( DoctorX_Hardening_Server_Rules::pieces() ) );
		$which = sanitize_file_name( (string) self::post( 'file' ) );
		$ng    = DoctorX_Hardening_Server_Rules::nginx( $pick );
		$ap    = DoctorX_Hardening_Server_Rules::apache( $pick );
		$all   = array_merge(
			array( 'doctorx-nginx-http.conf' => $ng['http'], 'doctorx-nginx-server.conf' => $ng['server'], 'doctorx-htaccess.txt' => $ap['htaccess'], 'doctorx-uploads-htaccess.txt' => $ap['uploads'], 'doctorx-wp-config-lines.txt' => DoctorX_Hardening_Server_Rules::wp_config_lines() ),
			$ng['files'],
			$ap['files']
		);
		if ( ! isset( $all[ $which ] ) ) {
			wp_die( esc_html__( 'No such file.', 'doctorx-hardening' ), '', array( 'response' => 404 ) );
		}
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $which . '"' );
		echo $all[ $which ]; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a text file for download.
		exit;
	}

	/** The new server lines are in place: the note that they need copying again goes. */
	public static function do_lines_done() {
		self::guard_reach( 'lines_done' );
		DoctorX_Hardening_Trusted_Names::lines_copied();
		self::back( __( 'Noted: the server lines hold the new addresses.', 'doctorx-hardening' ), 'success', 'drx-rules' );
	}

	/* ------------------------------------------------------------------ the screen */

	private static function check( $name, $on, $label, $help = '', $describedby = '' ) {
		$id = 'drx-g-' . $name;
		echo '<label for="' . esc_attr( $id ) . '"><input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="1" ' . checked( (bool) $on, true, false ) . '> ' . esc_html( $label ) . '</label>';
		if ( '' !== $help ) {
			echo '<p class="description">' . esc_html( $help ) . '</p>';
		}
	}

	private static function number( $name, $value, $label, $min, $max ) {
		$id = 'drx-g-' . $name;
		echo '<label for="' . esc_attr( $id ) . '" class="drx-g-num">' . esc_html( $label ) . ' <input type="number" class="small-text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '" min="' . (int) $min . '" max="' . (int) $max . '"></label> ';
	}

	public static function render() {
		$s   = DoctorX_Hardening_Guard::settings();
		$msg = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'guard_msg' );
		if ( is_array( $msg ) ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . '" id="drx-g-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p></div>';
		}
		echo '<div id="drx-guard">';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Everything on this page is off until you switch it on, and each part says how to undo it. The parts that change the web server or Cloudflare are generated here for you to put in place, or sent to Cloudflare only when you press Apply after reading the preview.', 'doctorx-hardening' ) . '</p>';
		$me = DoctorX_Hardening_Guard::ip();
		/* translators: %s: an internet address */
		echo '<p id="drx-g-you">' . esc_html( sprintf( __( 'Your address as this site sees it: %s.', 'doctorx-hardening' ), '' !== $me ? $me : __( 'unknown', 'doctorx-hardening' ) ) ) . ' ' . esc_html( DoctorX_Hardening_Guard::never_paused( $me ) ? __( 'It is not paused (trusted, or the server\'s own network).', 'doctorx-hardening' ) : __( 'It is not on the trusted list.', 'doctorx-hardening' ) ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-g-form">';
		echo '<input type="hidden" name="action" value="drxh_guard_save">';
		wp_nonce_field( 'drxh_guard_save' );

		echo '<h2 id="drx-lockout">' . esc_html__( 'Password-guess lockout', 'doctorx-hardening' ) . '</h2>';
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Lockout', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'lockout', $s['lockout'], __( 'Pause an internet address that keeps failing to sign in', 'doctorx-hardening' ), __( 'Counted per address, whatever account is tried. A paused address cannot sign in even with the right password. The site\'s other pages are not affected.', 'doctorx-hardening' ) );
		echo '<p>';
		self::number( 'lock_fails', $s['lock_fails'], __( 'Failures', 'doctorx-hardening' ), 2, 100 );
		self::number( 'lock_hours', $s['lock_hours'], __( 'within hours', 'doctorx-hardening' ), 1, 720 );
		self::number( 'lock_days', $s['lock_days'], __( 'pause for days', 'doctorx-hardening' ), 1, 365 );
		self::number( 'soft_minutes', $s['soft_minutes'], __( 'minutes for an administrator\'s own address', 'doctorx-hardening' ), 5, 1440 );
		echo '</p>';
		self::check( 'lock_names', $s['lock_names'], __( 'Pause at once an address that tries a name that is not an account here', 'doctorx-hardening' ), __( 'Only a guesser types "admin" on a site with no such account. Not for an address an administrator signed in from in the last 30 days.', 'doctorx-hardening' ) );
		$state = DoctorX_Hardening_Guard::lockout_state();
		if ( 'constant' === $state ) {
			echo '<p><strong>' . esc_html__( 'Not working now: the line DOCTORX_HARDENING_NO_LOCKOUT in wp-config.php switches it off.', 'doctorx-hardening' ) . '</strong></p>';
		} elseif ( 'wordfence' === $state ) {
			echo '<p><strong>' . esc_html__( 'Standing aside: Wordfence\'s own sign-in lockout is on, and a visitor is not judged by two counters.', 'doctorx-hardening' ) . '</strong></p>';
		} elseif ( 'other' === $state ) {
			echo '<p><strong>' . esc_html__( 'Standing aside: another sign-in lockout counts failed sign-ins on this site (for example a must-use file of your own), and a visitor is not judged by two counters. Lift (here or with wp doctorx-hardening unlock) also lifts its pause of an address.', 'doctorx-hardening' ) . '</strong></p>';
		}
		echo '</td></tr><tr><th scope="row"><label for="drx-g-trusted">' . esc_html__( 'Trusted addresses', 'doctorx-hardening' ) . '</label></th><td>';
		echo '<textarea id="drx-g-trusted" name="trusted" rows="3" class="code" placeholder="203.0.113.7&#10;198.51.100.0/24">' . esc_textarea( (string) $s['trusted'] ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Not paused and not banned: your office, your home, your own tools. One address or range per line. The server itself and private networks are not paused either.', 'doctorx-hardening' ) . '</p>';
		self::names_lines();
		echo '</td></tr>';
		echo '<tr><th scope="row"><label for="drx-g-proxy_header">' . esc_html__( 'Behind a proxy', 'doctorx-hardening' ) . '</label></th><td><select id="drx-g-proxy_header" name="proxy_header">';
		foreach ( array( '' => __( 'No: the address the server sees is the visitor\'s', 'doctorx-hardening' ), 'HTTP_CF_CONNECTING_IP' => 'Cloudflare (CF-Connecting-IP)', 'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For', 'HTTP_X_REAL_IP' => 'X-Real-IP', 'HTTP_TRUE_CLIENT_IP' => 'True-Client-IP' ) as $v => $l ) {
			echo '<option value="' . esc_attr( $v ) . '" ' . selected( $s['proxy_header'], $v, false ) . '>' . esc_html( $l ) . '</option>';
		}
		echo '</select><p><label for="drx-g-proxies">' . esc_html__( 'The proxy\'s own addresses (the header is believed only from these):', 'doctorx-hardening' ) . '</label><br><textarea id="drx-g-proxies" name="proxies" rows="3" class="code">' . esc_textarea( (string) $s['proxies'] ) . '</textarea></p>';
		echo '<p class="description">' . esc_html__( 'Leave "No" when your web server already passes on the visitor\'s real address (most hosts with Cloudflare do). If every visitor shows the same address above, it does not.', 'doctorx-hardening' ) . '</p>';
		echo '<p class="description">' . esc_html__( 'The other DoctorX plugins on this site follow this choice too when they tell one visitor from another (limits, consent records, sign-in records). Like the sign-in guard, they believe the header only from the proxy addresses listed here. With no address listed, they keep their own choice on Settings > General.', 'doctorx-hardening' ) . '</p>';
		self::real_ip_part( $s );
		echo '</td></tr></table>';
		echo '<div class="drx-g-way" id="drx-g-way-lockout"><p><strong>' . esc_html__( 'If you ever shut yourself out:', 'doctorx-hardening' ) . '</strong> ' . esc_html__( 'wait for the pause to end, sign in from another network (a phone without Wi-Fi), or have your web host add this line to wp-config.php, above "That\'s all, stop editing":', 'doctorx-hardening' ) . '<br><code>define( \'DOCTORX_HARDENING_NO_LOCKOUT\', true );</code><br>' . esc_html__( 'or run on the server:', 'doctorx-hardening' ) . ' <code>wp doctorx-hardening unlock --all</code></p></div>';

		echo '<h2 id="drx-doors">' . esc_html__( 'Messages and small doors', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Sign-in page', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'one_message', $s['one_message'], __( 'One message for a wrong name and a wrong password', 'doctorx-hardening' ), __( 'The sign-in page no longer says which names are accounts here, and "Lost your password?" no longer says whether an account exists.', 'doctorx-hardening' ) );
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Doors', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'no_app_passwords', $s['no_app_passwords'], __( 'No application passwords', 'doctorx-hardening' ), __( 'Keys made for apps stop working. Leave unticked if an app or service signs in with one.', 'doctorx-hardening' ) );
		self::check( 'no_xmlrpc', $s['no_xmlrpc'], __( 'No XML-RPC', 'doctorx-hardening' ), __( 'The old remote-publishing door (xmlrpc.php) answers nothing. Leave unticked if Jetpack or the WordPress mobile app is used with this site.', 'doctorx-hardening' ) );
		self::check( 'no_embed_author', $s['no_embed_author'], __( 'No author names in embeds', 'doctorx-hardening' ), __( 'When another site embeds one of your posts, the answer no longer names its author.', 'doctorx-hardening' ) );
		self::check( 'hide_version', $s['hide_version'], __( 'Hide the WordPress version', 'doctorx-hardening' ), __( 'From the page head and from the addresses of WordPress\'s own files (a mark made from the version takes its place, so caches still get a new address after an update). Visible in every page\'s source, so it changes what visitors and crawlers download, but nothing they read.', 'doctorx-hardening' ) );
		echo '</td></tr></table>';

		echo '<h2 id="drx-required">' . esc_html__( 'Two-step sign-in required', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Required for', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'require_2fa', $s['require_2fa'], __( 'Require two-step sign-in for these roles', 'doctorx-hardening' ), __( 'Before the date, signing in takes each of them to the set-up screen, which says by when (they can go on to the rest of the dashboard from there). From the date, every screen of the dashboard opens the set-up screen first, until they have set it up (their profile and signing out still work).', 'doctorx-hardening' ) );
		echo '<fieldset><legend class="screen-reader-text">' . esc_html__( 'Roles', 'doctorx-hardening' ) . '</legend>';
		foreach ( wp_roles()->roles as $key => $role ) {
			echo '<label style="display:inline-block;margin-right:1em"><input type="checkbox" name="require_roles[]" value="' . esc_attr( $key ) . '" ' . checked( in_array( $key, $s['require_roles'], true ), true, false ) . '> ' . esc_html( translate_user_role( $role['name'] ) ) . '</label>';
		}
		echo '</fieldset><p><label for="drx-g-require_from">' . esc_html__( 'From', 'doctorx-hardening' ) . '</label> <input type="date" id="drx-g-require_from" name="require_from" value="' . esc_attr( (string) $s['require_from'] ) . '"> <span class="description">' . esc_html__( 'Empty: from now. In the site\'s own time zone.', 'doctorx-hardening' ) . '</span></p>';
		if ( ! DoctorX_Hardening::is_on( 'two_step' ) ) {
			echo '<p><strong>' . esc_html__( '"Offer two-step sign-in" is off on the first tab, so nothing is required while it is off.', 'doctorx-hardening' ) . '</strong></p>';
		}
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Code by email', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'mail_code', $s['mail_code'], __( 'Offer "Email me a code instead" on the code page', 'doctorx-hardening' ), __( 'For somebody without their phone: eight digits to the account\'s own email address, good once for ten minutes. Wrong tries count under the same limits as wrong codes from the app. Weaker than the app: whoever has both the password and the email account gets in.', 'doctorx-hardening' ) );
		echo '</td></tr></table>';
		self::front_rows( $s );

		echo '<h2 id="drx-door">' . esc_html__( 'Hidden sign-in door', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Door', 'doctorx-hardening' ) . '</th><td>';
		if ( is_multisite() ) {
			echo '<p>' . esc_html__( 'Not offered on a multisite network in this version.', 'doctorx-hardening' ) . '</p>';
		} else {
			self::check( 'door', $s['door'], __( 'Move the sign-in page to an address of your own', 'doctorx-hardening' ), __( 'Strangers who ask for wp-login.php or /wp-admin/ get "not found". Links that set a new password, signing out, protected posts, and everybody who is signed in keep working. So do the site\'s forms, the REST API, XML-RPC, scheduled jobs and WP-CLI. The new address is not shown to a stranger: a "Log in" link your theme prints, "log in to reply" and plugins that send visitors to the sign-in page keep wp-login.php, which answers them "not found" (people signed in, and a browser that came through the door before, are taken to the new address). Do not use it where visitors sign in themselves (a shop, a members\' area, comments that need an account).', 'doctorx-hardening' ) );
			echo '<p><label for="drx-g-door_slug">' . esc_html( home_url( '/' ) ) . '</label><input type="text" id="drx-g-door_slug" name="door_slug" value="' . esc_attr( (string) $s['door_slug'] ) . '" class="regular-text" style="max-width:16em" pattern="[a-z0-9][a-z0-9-]{2,48}[a-z0-9]" autocomplete="off">/</p>';
			echo '<p><label for="drx-g-door_written"><input type="checkbox" id="drx-g-door_written" name="door_written" value="1"> ' . esc_html__( 'I have written the new address down', 'doctorx-hardening' ) . '</label></p>';
			if ( DoctorX_Hardening_Door::active() ) {
				/* translators: %s: address */
				echo '<p id="drx-g-door-now"><strong>' . esc_html( sprintf( __( 'Your sign-in page: %s', 'doctorx-hardening' ), DoctorX_Hardening_Door::url() ) ) . '</strong></p>';
			} elseif ( $s['door'] && defined( 'DOCTORX_HARDENING_NO_DOOR' ) && DOCTORX_HARDENING_NO_DOOR ) {
				echo '<p><strong>' . esc_html__( 'Not working now: the line DOCTORX_HARDENING_NO_DOOR in wp-config.php keeps wp-login.php open.', 'doctorx-hardening' ) . '</strong></p>';
			}
			echo '<div class="drx-g-way"><p><strong>' . esc_html__( 'If you ever lose the address:', 'doctorx-hardening' ) . '</strong> ' . esc_html__( 'it was emailed to the administration address when it was set. Or have your web host add this line to wp-config.php:', 'doctorx-hardening' ) . '<br><code>define( \'DOCTORX_HARDENING_NO_DOOR\', true );</code><br>' . esc_html__( 'or run on the server:', 'doctorx-hardening' ) . ' <code>wp doctorx-hardening door off</code></p></div>';
		}
		echo '</td></tr></table>';

		echo '<h2 id="drx-probe">' . esc_html__( 'Probe ban', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Scanners', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'probe_ban', $s['probe_ban'], __( 'Ban an address that asks for scanner-only addresses', 'doctorx-hardening' ), __( '.env, .git, copies of wp-config.php, phpMyAdmin, database dumps and the like, when they are not found. The banned address gets "forbidden" from the whole site. Search engines and AI crawlers are not counted, nor are trusted addresses or an address an administrator signed in from.', 'doctorx-hardening' ) );
		echo '<p class="description">' . esc_html__( 'If you are ever banned yourself: sign in from another network and lift the ban below, or have your web host add this line to wp-config.php:', 'doctorx-hardening' ) . ' <code>define( \'DOCTORX_HARDENING_NO_PROBE_BAN\', true );</code> ' . esc_html__( 'or run on the server:', 'doctorx-hardening' ) . ' <code>wp doctorx-hardening unban --all</code></p>';
		echo '<p>';
		self::number( 'probe_hits', $s['probe_hits'], __( 'Different addresses within an hour', 'doctorx-hardening' ), 2, 50 );
		self::number( 'probe_days', $s['probe_days'], __( 'ban for days', 'doctorx-hardening' ), 1, 90 );
		echo '</p></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Any "not found"', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'any404', $s['any404'], __( 'Also ban an address that gets many "not found" answers of any kind', 'doctorx-hardening' ), __( 'For scanners that try page after page that is not there. Missing images, scripts, styles and fonts are not counted, nor are signed-in people, crawlers and trusted addresses. At most five addresses are banned this way in five minutes. When more than 75 addresses reach the count in the same five minutes, nobody is banned for it (a broken link or a moved page does that) and this screen says so. Works while the probe ban above is on, with the same days.', 'doctorx-hardening' ) );
		echo '<p>';
		self::number( 'any404_hits', $s['any404_hits'], __( '"Not found" answers within five minutes', 'doctorx-hardening' ), 10, 500 );
		echo '</p>';
		$any = DoctorX_Hardening_Probe_Ban::any_state();
		if ( ! empty( $any['stopped'] ) && (int) $any['stopped'] > time() - DAY_IN_SECONDS ) {
			/* translators: %s: how long ago */
			echo '<p class="notice notice-warning inline" id="drx-g-any-stopped" style="padding:8px 12px">' . esc_html( sprintf( __( 'More than 75 addresses reached the count in the same five minutes %s ago, so nobody was banned for it then. A link on the site may point to a page that is gone.', 'doctorx-hardening' ), human_time_diff( (int) $any['stopped'] ) ) ) . '</p>';
		}
		echo '</td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Cloudflare', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'cf_purge', $s['cf_purge'], __( 'When a page changes, have Cloudflare forget it', 'doctorx-hardening' ), __( 'The changed page, the home page and the feed, with the token below (it needs the "Cache Purge" permission). Other DoctorX plugins can ask for more addresses.', 'doctorx-hardening' ) );
		self::check( 'cf_bans_auto', $s['cf_bans_auto'], __( 'Send new bans to Cloudflare by themselves', 'doctorx-hardening' ), __( 'A minute after a ban, the ban list goes to Cloudflare as managed challenges for this site\'s zone, the same as the send button under "Banned addresses", and bans that ended are taken away. It needs the token below with the "Firewall Services" permission.', 'doctorx-hardening' ) );
		self::check( 'cf_apo', $s['cf_apo'], __( 'Tell Cloudflare APO which pages it may keep', 'doctorx-hardening' ), __( 'For a site that uses Cloudflare\'s Automatic Platform Optimization: each page says "cf-edge-cache: cache" for visitors who are not signed in and "no-cache" for signed-in people, so Cloudflare can answer visitors from its edge while the site is slow or down. Cloudflare\'s own plugin sends the same header: tick this when you do not use it.', 'doctorx-hardening' ) );
		echo '</td></tr></table>';
		DoctorX_Hardening_Probe_Ban::remember_unnamed(); // A proxy that is not named, seen on this screen: its address is not counted.
		self::wave_section( $s );
		submit_button( __( 'Save these settings', 'doctorx-hardening' ) );
		echo '</form>';
		// The Update button above belongs to this form (its own nonce): pressing Enter in the settings never fetches.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-g-cf-form"><input type="hidden" name="action" value="drxh_guard_cf_ranges">';
		wp_nonce_field( 'drxh_guard_cf_ranges', '_wpnonce', true );
		echo '</form>';
		DoctorX_Hardening_Down_Page::section();
		DoctorX_Hardening_Login_Admin::import_box(); // Bring over Wordfence's settings: a preview first, then Apply.

		self::paused_list();
		self::bans_list();
		self::wave_panel();
		self::cloudflare_section();
		self::rules_section();
		DoctorX_Hardening_Self_Check::section();
		echo '</div>';
	}

	/**
	 * The visitor's own address behind the proxies the owner names (0.13.0, Feature Map row x.051), and the check of
	 * what this site sees for the person looking at the screen.
	 *
	 * @param array $s The guard's settings.
	 */
	private static function real_ip_part( array $s ) {
		echo '<div id="drx-g-real-ip" style="margin-top:12px">';
		self::check( 'real_ip', $s['real_ip'], __( 'Use the visitor\'s own address everywhere in Hardening', 'doctorx-hardening' ), __( 'The activity record then keeps the visitor\'s address behind your proxies (the proxy\'s address stays with each event\'s details), and every DoctorX plugin on this site counts visitors by the same address as the sign-in guard. A request from any other address that sends a forwarded header is not believed.', 'doctorx-hardening' ) );
		self::check( 'proxy_cf', $s['proxy_cf'], __( 'Cloudflare\'s published addresses are my proxies too', 'doctorx-hardening' ), __( 'A request from one of them names its visitor in CF-Connecting-IP, which Cloudflare writes itself. Only with the box above ticked.', 'doctorx-hardening' ) );
		$at = DoctorX_Hardening_Guard::cf_ranges_at();
		echo '<p id="drx-g-cf-list">' . esc_html(
			$at
				/* translators: 1: number of address ranges, 2: a date and time */
				? sprintf( __( 'Cloudflare\'s list: %1$d address ranges, fetched %2$s.', 'doctorx-hardening' ), count( DoctorX_Hardening_Guard::cf_ranges() ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $at ) )
				/* translators: %d: number of address ranges */
				: sprintf( __( 'Cloudflare\'s list: %d address ranges, the list that came with the plugin.', 'doctorx-hardening' ), count( DoctorX_Hardening_Guard::cf_ranges() ) )
		) . ' <button type="submit" class="button" form="drx-g-cf-form" id="drx-g-cf-update">' . esc_html__( 'Update Cloudflare\'s list', 'doctorx-hardening' ) . '</button></p>';
		echo '<p class="description">' . esc_html__( 'The list is fetched from Cloudflare (api.cloudflare.com) only when you press the button.', 'doctorx-hardening' ) . '</p>';
		// The check: what this request looks like to the site (read only, to show it).
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? DoctorX_Hardening_Guard::plain( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : ''; // Shown as an address only.
		$sent   = array();
		foreach ( array( 'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP', 'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For', 'HTTP_X_REAL_IP' => 'X-Real-IP', 'HTTP_TRUE_CLIENT_IP' => 'True-Client-IP' ) as $key => $label ) {
			if ( isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) && '' !== $_SERVER[ $key ] ) {
				$sent[] = $label . ': ' . mb_substr( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ), 0, 200 ); // Shown, escaped, only.
			}
		}
		$me = DoctorX_Hardening_Guard::ip();
		echo '<table class="widefat striped" id="drx-g-seen" style="max-width:760px"><caption class="screen-reader-text">' . esc_html__( 'What this site sees for you now', 'doctorx-hardening' ) . '</caption><tbody>';
		echo '<tr><th scope="row">' . esc_html__( 'The request came from', 'doctorx-hardening' ) . '</th><td><code>' . esc_html( '' !== $remote ? $remote : __( 'unknown', 'doctorx-hardening' ) ) . '</code></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Forwarded headers it sent', 'doctorx-hardening' ) . '</th><td>' . ( $sent ? '<code>' . implode( '</code><br><code>', array_map( 'esc_html', $sent ) ) . '</code>' : esc_html__( 'none', 'doctorx-hardening' ) ) . '</td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Your address for Hardening', 'doctorx-hardening' ) . '</th><td><strong id="drx-g-seen-ip">' . esc_html( '' !== $me ? $me : __( 'unknown', 'doctorx-hardening' ) ) . '</strong> ';
		if ( '' !== $me && $me !== $remote ) {
			echo esc_html__( '(from the forwarded header: the request came from a proxy you named)', 'doctorx-hardening' );
		} elseif ( $sent ) {
			echo esc_html__( '(the forwarded headers were not believed: the request did not come from a proxy you named)', 'doctorx-hardening' );
		} else {
			echo esc_html__( '(the address the request came from)', 'doctorx-hardening' );
		}
		echo '</td></tr></tbody></table></div>';
	}

	private static function wave_section( array $s ) {
		echo '<h2 id="drx-wave">' . esc_html__( 'Many addresses at once', 'doctorx-hardening' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Waves', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'wave_watch', $s['wave_watch'], __( 'Count, in five-minute windows, how many addresses ask for pages', 'doctorx-hardening' ), __( 'Visitors who are not signed in, and how many of them are turned away (banned). The last three hours are shown below. No address is kept: only a short coded name for five minutes. A visitor already seen in the window costs one read and no write.', 'doctorx-hardening' ) );
		echo '<p>';
		self::number( 'wave_ips', $s['wave_ips'], __( 'A wave from this many different addresses (or turned away) in five minutes', 'doctorx-hardening' ), 20, 100000 );
		echo '</p>';
		self::check( 'wave_mail', $s['wave_mail'], __( 'Mail me when a wave comes', 'doctorx-hardening' ), __( 'One short mail to the administration address of Settings, General, with the counts and the pages asked most. After a mail, no other one for four hours. Works while the counting above is on.', 'doctorx-hardening' ) );
		echo '<p class="description">' . esc_html__( 'A server whose PHP workers are all busy cannot run WordPress, so that part of a wave is not counted here. The lane ceilings in "Lines for your web server" keep each lane of traffic to its share.', 'doctorx-hardening' ) . '</p>';
		echo '</td></tr></table>';
	}

	/** Many addresses at once: the last three hours (shown while the counting is on, or while it holds windows). */
	private static function wave_panel() {
		$hist = DoctorX_Hardening_Wave::history();
		if ( ! DoctorX_Hardening_Guard::on( 'wave_watch' ) && ! $hist ) {
			return;
		}
		echo '<h2 id="drx-wave-panel">' . esc_html__( 'The last three hours', 'doctorx-hardening' ) . '</h2>';
		$rows  = DoctorX_Hardening_Wave::rows();
		$waves = count( array_filter( wp_list_pluck( $rows, 'wave' ) ) );
		$busy  = array_filter(
			$rows,
			static function ( $r ) {
				return (int) $r['ips'] > 0 || (int) $r['away'] > 0;
			}
		);
		/* translators: %d: how many windows */
		echo '<p id="drx-g-wave-sum" role="status">' . esc_html( $waves ? sprintf( _n( '%d five-minute window reached the wave number.', '%d five-minute windows reached the wave number.', $waves, 'doctorx-hardening' ), $waves ) : __( 'No wave in the last three hours.', 'doctorx-hardening' ) ) . '</p>';
		if ( ! $busy ) {
			echo '<p>' . esc_html__( 'Nothing counted yet. A window is added up when the next one starts.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped drx-g-wave"><thead><tr><th scope="col">' . esc_html__( 'Five minutes from', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Addresses', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Turned away', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Asked most', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
		foreach ( array_slice( $busy, 0, 36 ) as $r ) {
			$top = (array) $r['p'];
			$top = $top ? (string) array_key_first( $top ) : '';
			echo '<tr' . ( ! empty( $r['wave'] ) ? ' class="drx-g-wave-hit"' : '' ) . '><td>' . esc_html( wp_date( get_option( 'time_format' ), (int) $r['w'] * DoctorX_Hardening_Wave::WINDOW ) ) . ( ! empty( $r['wave'] ) ? ' <strong>' . esc_html__( 'wave', 'doctorx-hardening' ) . '</strong>' : '' ) . '</td><td>' . esc_html( ( ! empty( $r['full'] ) ? __( 'at least', 'doctorx-hardening' ) . ' ' : '' ) . number_format_i18n( (int) $r['ips'] ) ) . '</td><td>' . esc_html( number_format_i18n( (int) $r['away'] ) ) . '</td><td class="drx-g-wave-path">' . esc_html( $top ) . '</td></tr>';
		}
		echo '</tbody></table>';
		echo '<p class="description">' . esc_html__( 'Quiet windows are left out. Numbers in the page paths are shown as N.', 'doctorx-hardening' ) . '</p>';
	}

	private static function lift_button( $action, $ip, $label ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline"><input type="hidden" name="action" value="' . esc_attr( 'drxh_guard_' . $action ) . '"><input type="hidden" name="ip" value="' . esc_attr( $ip ) . '">';
		wp_nonce_field( 'drxh_guard_' . $action );
		echo '<button class="button button-small">' . esc_html( $label ) . '</button></form>';
	}

	private static function paused_list() {
		$paused = DoctorX_Hardening_Guard::paused();
		echo '<h2 id="drx-paused">' . esc_html__( 'Paused addresses', 'doctorx-hardening' ) . '</h2>';
		if ( ! $paused ) {
			echo '<p>' . esc_html__( 'None.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Address', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Paused', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Why', 'doctorx-hardening' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Lift', 'doctorx-hardening' ) . '</span></th></tr></thead><tbody>';
		foreach ( array_slice( $paused, 0, 200, true ) as $ip => $p ) {
			echo '<tr><td>' . esc_html( $ip ) . '</td><td>' . esc_html( DoctorX_Hardening_Two_Step::until_words( $p['until'] ) ) . '</td><td>' . esc_html( $p['why'] ) . '</td><td>';
			self::lift_button( 'lift', $ip, __( 'Lift', 'doctorx-hardening' ) );
			echo '</td></tr>';
		}
		echo '</tbody></table><p>';
		self::lift_button( 'lift', 'all', __( 'Lift every pause', 'doctorx-hardening' ) );
		echo '</p>';
	}

	private static function bans_list() {
		$bans = DoctorX_Hardening_Probe_Ban::current();
		echo '<h2 id="drx-bans">' . esc_html__( 'Banned addresses', 'doctorx-hardening' ) . '</h2>';
		if ( ! $bans ) {
			echo '<p>' . esc_html__( 'None.', 'doctorx-hardening' ) . '</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Address', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Banned', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Why', 'doctorx-hardening' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Lift', 'doctorx-hardening' ) . '</span></th></tr></thead><tbody>';
			foreach ( array_slice( $bans, 0, 200, true ) as $ip => $b ) {
				echo '<tr><td>' . esc_html( $ip ) . '</td><td>' . esc_html( DoctorX_Hardening_Two_Step::until_words( (int) $b['until'] ) ) . '</td><td>' . esc_html( (string) $b['why'] ) . '</td><td>';
				self::lift_button( 'unban', $ip, __( 'Lift', 'doctorx-hardening' ) );
				echo '</td></tr>';
			}
			echo '</tbody></table><p>';
			self::lift_button( 'unban', 'all', __( 'Lift every ban', 'doctorx-hardening' ) );
			echo '</p>';
		}
		if ( DoctorX_Hardening_Cloudflare::connected() ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_bans">';
			wp_nonce_field( 'drxh_guard_cf_bans' );
			echo '<p><label><input type="checkbox" name="apply" value="1"> ' . esc_html__( 'Send them now', 'doctorx-hardening' ) . '</label> <button class="button">' . esc_html__( 'Send the ban list to Cloudflare (preview first)', 'doctorx-hardening' ) . '</button></p>';
			echo '<p class="description">' . esc_html__( 'Each banned address gets a managed challenge at Cloudflare for this site\'s zone (a person passes it with a click). Addresses whose ban ended are taken away again. Without the tick you only see what would change.', 'doctorx-hardening' ) . '</p></form>';
		}
	}

	/** The dynamic address line of each host name on the trusted list (nothing when there is none). */
	private static function names_lines() {
		$names = DoctorX_Hardening_Trusted_Names::names();
		if ( ! $names ) {
			return;
		}
		echo '<ul id="drx-g-names" class="drx-g-names">';
		foreach ( $names as $name ) {
			echo '<li>' . esc_html( DoctorX_Hardening_Trusted_Names::words( $name ) ) . '</li>';
		}
		echo '</ul><p class="description">' . esc_html__( 'A host name (for example a changing address for your home) is looked up every 15 minutes, and only the address it points to now is trusted: one IPv4 and one IPv6 address at most. A lookup that finds a private address, a reserved address, an address many people share or more than one address of a kind keeps the last good address. When the name has no address of a kind any more, that address is kept until the next lookup and then no longer trusted. When lookups fail, the last good address is trusted for a day at most.', 'doctorx-hardening' ) . '</p>';
	}

	/**
	 * The DoctorX rules that still let an old address of a trusted name through (nothing when there is none), with
	 * Preview and Apply.
	 *
	 * @param array $zones The zones the token sees (name => id).
	 */
	private static function stale_section( array $zones ) {
		$rows = DoctorX_Hardening_Cloudflare::stale();
		if ( ! $rows ) {
			return;
		}
		$names = array_flip( $zones );
		$reach = self::may_reach();
		echo '<h3 id="drx-cf-stale">' . esc_html__( 'DoctorX rules that still hold an old address', 'doctorx-hardening' ) . '</h3>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'A trusted host name moved to another address or lost one, and these DoctorX rules at Cloudflare still leave the old address out of their block, challenge or rate limit (as DoctorX last read or wrote them). Someone else can have that address now. Apply changes only that address in each rule. With the follow box below ticked, this happens by itself.', 'doctorx-hardening' ) . '</p><ul id="drx-cf-stale-list" class="drx-g-names">';
		foreach ( $rows as $row ) {
			$now = '' === $row['new']
				/* translators: 1: zone name, 2: rule title, 3: old address, 4: host name */
				? sprintf( __( '%1$s, %2$s: %3$s (%4$s no longer has an address of that kind)', 'doctorx-hardening' ), $names[ $row['zone'] ] ?? $row['zone'], $row['title'], $row['old'], $row['name'] )
				/* translators: 1: zone name, 2: rule title, 3: old address, 4: host name, 5: new address */
				: sprintf( __( '%1$s, %2$s: %3$s (%4$s points to %5$s now)', 'doctorx-hardening' ), $names[ $row['zone'] ] ?? $row['zone'], $row['title'], $row['old'], $row['name'], $row['new'] );
			echo '<li>' . esc_html( $now ) . '</li>';
		}
		echo '</ul>';
		if ( ! $reach ) {
			echo '<p>' . esc_html__( 'On a network only a network administrator changes these.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_stale">';
		wp_nonce_field( 'drxh_guard_cf_stale' );
		echo '<p><button class="button">' . esc_html__( 'Preview', 'doctorx-hardening' ) . '</button></p></form>';
		$kept = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf_stale' );
		if ( ! is_array( $kept ) || empty( $kept['preview']['zones'] ) ) {
			return;
		}
		$plans = false;
		echo '<div id="drx-cf-stale-preview">';
		foreach ( $kept['preview']['zones'] as $zid => $z ) {
			echo '<h4>' . esc_html( $names[ $zid ] ?? $zid ) . '</h4><ul class="drx-g-names">';
			if ( '' !== (string) $z['error'] ) {
				/* translators: %s: Cloudflare's answer */
				echo '<li>' . esc_html( sprintf( __( 'Cloudflare could not be read: %s', 'doctorx-hardening' ), $z['error'] ) ) . '</li>';
			}
			foreach ( (array) $z['items'] as $it ) {
				$plans = true;
				$what  = null === $it['rule']
					? __( 'would take it away: it would hold no address', 'doctorx-hardening' )
					/* translators: 1: the addresses the rule holds now, 2: the addresses it would hold */
					: sprintf( __( 'would change %1$s to %2$s', 'doctorx-hardening' ), $it['from'] ? implode( ' ', $it['from'] ) : '-', $it['to'] ? implode( ' ', $it['to'] ) : '-' );
				echo '<li>' . esc_html( $it['title'] . ': ' . $what ) . '</li>';
			}
			foreach ( (array) $z['alone'] as $t ) {
				echo '<li>' . esc_html( $t . ': ' . __( 'left alone: changed in the dashboard since DoctorX wrote it', 'doctorx-hardening' ) ) . '</li>';
			}
			if ( ! $z['items'] && ! $z['alone'] && '' === (string) $z['error'] ) {
				echo '<li>' . esc_html__( 'Nothing to change: the rules no longer hold the old address.', 'doctorx-hardening' ) . '</li>';
			}
			echo '</ul>';
		}
		if ( $plans ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_stale_apply"><input type="hidden" name="digest" value="' . esc_attr( (string) $kept['preview']['digest'] ) . '">';
			wp_nonce_field( 'drxh_guard_cf_stale_apply' );
			echo '<p><button class="button button-primary" id="drx-cf-stale-apply">' . esc_html__( 'Apply this at Cloudflare', 'doctorx-hardening' ) . '</button> <span class="description">' . esc_html__( 'What this changes on each zone is kept first, for that zone\'s Undo.', 'doctorx-hardening' ) . '</span></p></form>';
		}
		echo '</div>';
	}

	/** Trusted addresses on every zone: the ticks, the follow box, the preview per zone and Apply. */
	private static function office_section( array $zones ) {
		$site   = DoctorX_Hardening_Cloudflare::site_zone();
		$ticked = DoctorX_Hardening_Cloudflare::office_zones();
		$addrs  = DoctorX_Hardening_Cloudflare::office_set();
		$reach  = self::may_reach();
		echo '<h3 id="drx-cf-office">' . esc_html__( 'Trusted addresses on every zone', 'doctorx-hardening' ) . '</h3>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Tick the zones where your trusted addresses should get through. Each ticked zone gets one DoctorX rule, put first, that lets those addresses past its other custom rules, its rate limits and its managed rules. You see the difference for each zone first, and nothing changes at Cloudflare until you press Apply. Zones you do not tick are not read or changed.', 'doctorx-hardening' ) . '</p>';
		/* translators: %s: addresses */
		echo '<p id="drx-cf-office-addrs">' . esc_html( $addrs ? sprintf( __( 'Trusted addresses that would be sent: %s', 'doctorx-hardening' ), implode( ', ', $addrs ) ) : __( 'The trusted list has no address yet: add one under "Trusted addresses" above.', 'doctorx-hardening' ) ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_office">';
		wp_nonce_field( 'drxh_guard_cf_office' );
		echo '<fieldset id="drx-cf-office-zones" class="drx-g-zones"><legend class="screen-reader-text">' . esc_html__( 'Zones', 'doctorx-hardening' ) . '</legend>';
		foreach ( $zones as $name => $id ) {
			$fid = 'drx-cf-office-' . $id;
			echo '<label for="' . esc_attr( $fid ) . '"><input type="checkbox" id="' . esc_attr( $fid ) . '" name="office_zones[]" value="' . esc_attr( $id ) . '" ' . checked( in_array( $id, $ticked, true ), true, false ) . disabled( $reach, false, false ) . '> ' . esc_html( $name ) . ( $id === $site ? ' ' . esc_html__( '(this site)', 'doctorx-hardening' ) : '' ) . '</label><br>';
		}
		echo '</fieldset>';
		echo '<p><label for="drx-cf-office-follow"><input type="checkbox" id="drx-cf-office-follow" name="office_follow" value="1" ' . checked( DoctorX_Hardening_Cloudflare::follows(), true, false ) . disabled( $reach, false, false ) . '> ' . esc_html__( 'When a trusted host name points to a new address, change it in the DoctorX rules on the ticked zones by itself', 'doctorx-hardening' ) . '</label></p>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'Off until you tick it. Only that one address changes, in the DoctorX trusted-address rule and in the trusted addresses that the other DoctorX rules (block, challenge, probe paths, rate limit) leave out. This happens on the ticked zones, and on this site\'s own zone when DoctorX rules are applied there. The rest of each rule and every other rule stay as they are, and a rule you changed in the dashboard is left alone and noted. All these changes share one Undo point per zone. Each change is written to the activity record and shown above.', 'doctorx-hardening' ) . ' ' . esc_html__( 'Whoever controls the name\'s DNS can point it to another single address or take its address away. That changes only this one entry: a name gives no range, no private address and no address many people share.', 'doctorx-hardening' ) . '</p>';
		$refusals = DoctorX_Hardening_Cloudflare::refusals();
		if ( $refusals ) {
			$flip = array_flip( $zones );
			echo '<ul id="drx-cf-office-refused" class="drx-g-names">';
			foreach ( $refusals as $row ) {
				$zone = $flip[ $row['zone'] ] ?? $row['zone'];
				$when = DoctorX_Hardening_Two_Step::when_words( $row['next'] );
				$text = 'rate' === $row['kind']
					/* translators: 1: zone name, 2: HTTP status, 3: a time */
					? sprintf( __( '%1$s: Cloudflare did not let the token read the rate limiting rules (HTTP %2$d). For that zone the token needs the permission Zone → Zone WAF → Edit. DoctorX asks again by itself at %3$s, and at once when you save the token or the ticks or press Preview.', 'doctorx-hardening' ), $zone, $row['code'], $when )
					/* translators: 1: zone name, 2: HTTP status, 3: a time */
					: sprintf( __( '%1$s: Cloudflare did not let the token read the custom rules (HTTP %2$d). For that zone the token needs the permission Zone → Zone WAF → Edit. DoctorX asks again by itself at %3$s, and at once when you save the token or the ticks or press Preview.', 'doctorx-hardening' ), $zone, $row['code'], $when );
				echo '<li>' . esc_html( $text ) . '</li>';
			}
			echo '</ul>';
		}
		$unread = DoctorX_Hardening_Cloudflare::unread_zones();
		if ( $unread ) {
			$flip = array_flip( $zones );
			$list = array();
			foreach ( $unread as $zid ) {
				$list[] = $flip[ $zid ] ?? $zid;
			}
			/* translators: %s: zone names */
			echo '<p id="drx-cf-office-unread">' . esc_html( sprintf( __( 'Not read yet: %s. DoctorX reads each of these zones once, when this screen is opened, at Save, or with the follow box ticked at the next lookup of the trusted names. Until then a followed address does not change the DoctorX rules there that it has no record of, and they are not in the list of rules that still hold an old address.', 'doctorx-hardening' ), implode( ', ', $list ) ) ) . '</p>';
		}
		$differs = DoctorX_Hardening_Cloudflare::differs();
		if ( $differs ) {
			$flip = array_flip( $zones );
			echo '<p>' . esc_html__( 'These DoctorX rules were not as DoctorX would write them when their zone was first read (changed in the dashboard, or applied with other settings). A followed address does not change them. Apply the DoctorX rules on that zone again to have them followed.', 'doctorx-hardening' ) . '</p><ul id="drx-cf-office-differs" class="drx-g-names">';
			foreach ( $differs as $row ) {
				echo '<li>' . esc_html( ( $flip[ $row['zone'] ] ?? $row['zone'] ) . ', ' . $row['title'] ) . '</li>';
			}
			echo '</ul>';
		}
		if ( $reach ) {
			echo '<p><button class="button button-primary">' . esc_html__( 'Save and preview', 'doctorx-hardening' ) . '</button></p>';
		} else {
			echo '<p>' . esc_html__( 'On a network only a network administrator changes these.', 'doctorx-hardening' ) . '</p>';
		}
		echo '</form>';
		$kept = $reach ? DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf_office' ) : null;
		if ( ! is_array( $kept ) || empty( $kept['preview']['zones'] ) ) {
			return;
		}
		$words = array(
			'add'     => __( 'would add (first in the zone)', 'doctorx-hardening' ),
			'replace' => __( 'would replace (it differs)', 'doctorx-hardening' ),
			'same'    => __( 'already there, unchanged', 'doctorx-hardening' ),
			'none'    => __( 'nothing to send: the trusted list has no address', 'doctorx-hardening' ),
			'remove'  => __( 'would take it away: the trusted list has no address left', 'doctorx-hardening' ),
		);
		$names = array_flip( $zones );
		$plans = false;
		echo '<div id="drx-cf-office-preview">';
		foreach ( $kept['preview']['zones'] as $zid => $z ) {
			echo '<h4>' . esc_html( $names[ $zid ] ?? $zid ) . '</h4><table class="widefat striped drx-g-diff"><tbody>';
			if ( '' !== (string) $z['error'] ) {
				/* translators: %s: Cloudflare's answer */
				echo '<tr><td colspan="2">' . esc_html( sprintf( __( 'Cloudflare could not be read: %s', 'doctorx-hardening' ), $z['error'] ) ) . '</td></tr>';
			}
			foreach ( (array) $z['lines'] as $l ) {
				echo '<tr><td>' . esc_html( $words[ $l[0] ] ?? $l[0] ) . '</td><td>' . esc_html( $l[1] ) . '</td></tr>';
			}
			echo '</tbody></table>';
			if ( $z['plan'] ) {
				$plans = true;
				echo '<details><summary>' . esc_html__( 'The rule as it would be sent', 'doctorx-hardening' ) . '</summary><textarea class="code" rows="6" readonly>' . esc_textarea( (string) wp_json_encode( $z['plan']['rule'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ) . '</textarea></details>';
			}
		}
		if ( $plans ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_office_apply"><input type="hidden" name="digest" value="' . esc_attr( (string) $kept['preview']['digest'] ) . '">';
			wp_nonce_field( 'drxh_guard_cf_office_apply' );
			echo '<p><button class="button button-primary" id="drx-cf-office-apply">' . esc_html__( 'Apply this at Cloudflare', 'doctorx-hardening' ) . '</button> <span class="description">' . esc_html__( 'What this changes on each zone is kept first, for that zone\'s Undo.', 'doctorx-hardening' ) . '</span></p></form>';
		}
		echo '</div>';
	}

	private static function cloudflare_section() {
		echo '<h2 id="drx-cf">' . esc_html__( 'Cloudflare edge rules', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'For a site whose address runs through Cloudflare. The rules stop scanners and password sprays at Cloudflare before they reach your server: they block scanner-only addresses and Google or Bing agents that Cloudflare does not verify, put a "checking your browser" step in front of the sign-in page, and limit sign-in attempts to 5 in 10 seconds per address. They do not touch search engines or AI crawlers that Cloudflare verifies, /.well-known/, /wp-json/, admin-ajax.php, feeds, sitemaps, caching or SEO settings, and your trusted addresses are left out of them.', 'doctorx-hardening' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" autocomplete="off"><input type="hidden" name="action" value="drxh_guard_cf_token">';
		wp_nonce_field( 'drxh_guard_cf_token' );
		if ( DoctorX_Hardening_Cloudflare::connected() ) {
			echo '<p id="drx-cf-state">' . esc_html__( 'A token is saved (sealed, it is not shown again).', 'doctorx-hardening' ) . ' <button class="button" name="forget" value="1">' . esc_html__( 'Forget the token', 'doctorx-hardening' ) . '</button></p>';
		} elseif ( ! empty( DoctorX_Hardening_Cloudflare::store()['token'] ) ) {
			echo '<p><strong>' . esc_html__( 'A token is saved but can no longer be opened (the site\'s security keys changed). Save it again.', 'doctorx-hardening' ) . '</strong></p>';
		}
		echo '<p><label for="drx-cf-token">' . esc_html__( 'Your Cloudflare API token', 'doctorx-hardening' ) . '</label><br><input type="password" id="drx-cf-token" name="token" class="regular-text" autocomplete="new-password" spellcheck="false"> <button class="button">' . esc_html__( 'Save and check', 'doctorx-hardening' ) . '</button> <a class="button" href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Make a token at Cloudflare', 'doctorx-hardening' ) . '<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'doctorx-hardening' ) . '</span></a></p>'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a link the administrator opens to make a token: nothing is loaded from there.
		echo '<p class="description">' . esc_html__( 'Permissions it needs, for the zones it should manage: Zone → Zone → Read. Zone → Zone WAF → Edit. Zone → Firewall Services → Edit (for the ban list). Zone → Cache Purge → Purge (only for "forget a changed page"). Keep it to your own zones.', 'doctorx-hardening' ) . '</p></form>';
		if ( ! DoctorX_Hardening_Cloudflare::connected() ) {
			return;
		}
		$zones = DoctorX_Hardening_Cloudflare::zones();
		if ( is_wp_error( $zones ) || ! $zones ) {
			echo '<p>' . esc_html__( 'The token sees no zone.', 'doctorx-hardening' ) . ( is_wp_error( $zones ) ? ' ' . esc_html( $zones->get_error_message() ) : '' ) . '</p>';
			return;
		}
		$kept = DoctorX_Hardening_Hold::get_for( get_current_user_id(), 'cf' );
		$site = DoctorX_Hardening_Cloudflare::site_zone();
		$zone = is_array( $kept ) ? (string) $kept['zone'] : $site;
		$opt  = is_array( $kept ) ? (array) $kept['opt'] : array( 'hosts' => array(), 'xmlrpc' => DoctorX_Hardening_Guard::on( 'no_xmlrpc' ), 'probe2' => false, 'rate' => true );
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_preview">';
		wp_nonce_field( 'drxh_guard_cf_preview' );
		echo '<table class="form-table" role="presentation"><tr><th scope="row"><label for="drx-cf-zone">' . esc_html__( 'Zone', 'doctorx-hardening' ) . '</label></th><td><select id="drx-cf-zone" name="zone">';
		foreach ( $zones as $name => $id ) {
			echo '<option value="' . esc_attr( $id ) . '" ' . selected( $zone, $id, false ) . '>' . esc_html( $name ) . '</option>';
		}
		echo '</select></td></tr><tr><th scope="row"><label for="drx-cf-hosts">' . esc_html__( 'Host names of this site', 'doctorx-hardening' ) . '</label></th><td><input type="text" id="drx-cf-hosts" name="hosts" class="regular-text" value="' . esc_attr( implode( ' ', (array) ( $opt['hosts'] ?? array() ) ) ) . '"><p class="description">' . esc_html__( 'Empty: the zone\'s name and www. Other host names of the zone (a mail server, another app) are not touched.', 'doctorx-hardening' ) . '</p></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Choices', 'doctorx-hardening' ) . '</th><td>';
		self::check( 'rate', ! empty( $opt['rate'] ), __( 'Limit sign-in posts (5 in 10 seconds per address)', 'doctorx-hardening' ), __( 'Cloudflare\'s Free plan has one rate-limit rule: a zone that uses it already keeps its own.', 'doctorx-hardening' ) );
		self::check( 'xmlrpc', ! empty( $opt['xmlrpc'] ), __( 'Also block xmlrpc.php', 'doctorx-hardening' ) );
		self::check( 'probe2', ! empty( $opt['probe2'] ), __( 'Also block the wider list of probe paths (one more rule)', 'doctorx-hardening' ) );
		echo '</td></tr></table><p><button class="button button-primary">' . esc_html__( 'Preview', 'doctorx-hardening' ) . '</button></p></form>';
		if ( is_array( $kept ) && ! empty( $kept['preview']['lines'] ) ) {
			$words = array( 'add' => __( 'would add', 'doctorx-hardening' ), 'replace' => __( 'would replace (it differs)', 'doctorx-hardening' ), 'same' => __( 'already there, unchanged', 'doctorx-hardening' ), 'skip' => __( 'skipped: the zone has another rate-limit rule, which stays', 'doctorx-hardening' ) );
			echo '<div id="drx-cf-preview"><h3>' . esc_html__( 'Preview', 'doctorx-hardening' ) . '</h3><table class="widefat striped drx-g-diff"><tbody>';
			foreach ( $kept['preview']['lines'] as $l ) {
				echo '<tr><td>' . esc_html( $words[ $l[0] ] ?? $l[0] ) . '</td><td>' . esc_html( $l[1] ) . '</td></tr>';
			}
			echo '</tbody></table>';
			/* translators: 1: number of rules the zone has, 2: number of rules that are not DoctorX's */
			echo '<p>' . esc_html( sprintf( __( 'The zone has %1$d custom rules now, %2$d of them not DoctorX\'s (those stay as they are). The Free plan allows five.', 'doctorx-hardening' ), (int) $kept['preview']['count'], (int) $kept['preview']['others'] ) ) . '</p>';
			echo '<details><summary>' . esc_html__( 'The rules as they would be sent', 'doctorx-hardening' ) . '</summary><textarea class="code" rows="10" readonly>' . esc_textarea( (string) wp_json_encode( $kept['preview']['plan'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ) . '</textarea></details>';
			if ( $kept['preview']['plan']['custom'] || $kept['preview']['plan']['rate'] ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_apply"><input type="hidden" name="digest" value="' . esc_attr( (string) $kept['preview']['digest'] ) . '">';
				wp_nonce_field( 'drxh_guard_cf_apply' );
				echo '<p><button class="button button-primary" id="drx-cf-apply">' . esc_html__( 'Apply this at Cloudflare', 'doctorx-hardening' ) . '</button> <span class="description">' . esc_html__( 'What this changes is kept first, for Undo: Undo takes back only the DoctorX rules this adds or changes, and leaves every other rule, also those you add in Cloudflare\'s dashboard later.', 'doctorx-hardening' ) . '</span></p></form>';
			}
			echo '</div>';
		}
		foreach ( $zones as $name => $id ) {
			$u = DoctorX_Hardening_Cloudflare::last_undo( $id );
			if ( ! $u ) {
				continue;
			}
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_undo"><input type="hidden" name="zone" value="' . esc_attr( $id ) . '">';
			wp_nonce_field( 'drxh_guard_cf_undo' );
			/* translators: 1: zone name, 2: what happened, 3: when */
			echo '<p>' . esc_html( sprintf( __( '%1$s: the DoctorX rules as they were %2$s (%3$s) are kept. Undo takes back only those. Rules added in the dashboard since stay.', 'doctorx-hardening' ), $name, $u['what'], DoctorX_Hardening_Two_Step::when_words( (int) $u['at'] ) ) ) . ' <button class="button">' . esc_html__( 'Undo', 'doctorx-hardening' ) . '</button></p></form>';
		}
		if ( self::may_reach() ) {
			DoctorX_Hardening_Cloudflare::first_read(); // The ticked zones not read yet, once, before the list below.
		}
		self::stale_section( $zones );
		self::office_section( $zones );
		if ( count( $zones ) > 1 ) {
			echo '<h3 id="drx-cf-copy">' . esc_html__( 'Copy the DoctorX rules to another zone', 'doctorx-hardening' ) . '</h3><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_cf_copy">';
			wp_nonce_field( 'drxh_guard_cf_copy' );
			echo '<p><label for="drx-cf-from">' . esc_html__( 'From', 'doctorx-hardening' ) . '</label> <select id="drx-cf-from" name="from">';
			foreach ( $zones as $name => $id ) {
				echo '<option value="' . esc_attr( $id ) . '">' . esc_html( $name ) . '</option>';
			}
			echo '</select> <label for="drx-cf-to">' . esc_html__( 'to', 'doctorx-hardening' ) . '</label> <select id="drx-cf-to" name="to">';
			foreach ( $zones as $name => $id ) {
				echo '<option value="' . esc_attr( $id ) . '">' . esc_html( $name ) . '</option>';
			}
			echo '</select> <label><input type="checkbox" name="apply" value="1"> ' . esc_html__( 'Copy them now', 'doctorx-hardening' ) . '</label> <button class="button">' . esc_html__( 'Copy (preview first)', 'doctorx-hardening' ) . '</button></p>';
			echo '<p class="description">' . esc_html__( 'The second zone gets the DoctorX rules it does not have yet, word for word (their host names too: preview the second zone afterwards to fit them to its own). Nothing of that zone is changed or taken away.', 'doctorx-hardening' ) . ' ' . esc_html__( 'The rule for your trusted addresses is not copied: tick the zone under "Trusted addresses on every zone" for it.', 'doctorx-hardening' ) . '</p></form>';
		}
	}

	/** When a trusted name's address changed after the server lines were shown or copied: say so, and offer to mark them copied. */
	private static function lines_note() {
		$due = DoctorX_Hardening_Trusted_Names::lines_due();
		DoctorX_Hardening_Trusted_Names::lines_shown();
		if ( ! $due ) {
			return;
		}
		echo '<div id="drx-rules-again" class="notice notice-warning inline"><p><strong>' . esc_html__( 'The server lines need copying again.', 'doctorx-hardening' ) . '</strong> ';
		foreach ( $due as $d ) {
			if ( '' === $d['new'] ) {
				/* translators: 1: host name, 2: internet address */
				echo esc_html( sprintf( __( '%1$s no longer makes %2$s trusted, and the lines you last saw or copied still hold it.', 'doctorx-hardening' ), $d['name'], $d['old'] ) ) . ' ';
				continue;
			}
			/* translators: 1: host name, 2: new address, 3: old address */
			echo esc_html( sprintf( __( '%1$s now points to %2$s, and the lines you last saw or copied hold %3$s.', 'doctorx-hardening' ), $d['name'], $d['new'], $d['old'] ) ) . ' ';
		}
		echo esc_html__( 'The web server reads only the lines it has, so it does not know of the change yet. The new lines are below: copy them (or download them) and give them to your web host again.', 'doctorx-hardening' ) . '</p>';
		if ( self::may_reach() ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_lines_done">';
			wp_nonce_field( 'drxh_guard_lines_done' );
			echo '<p><button class="button">' . esc_html__( 'The new lines are in place', 'doctorx-hardening' ) . '</button></p></form>';
		}
		echo '</div>';
	}

	private static function rules_section() {
		$all  = DoctorX_Hardening_Server_Rules::pieces();
		// Which pieces of server lines to show (the GET form just below): only what is printed changes, nothing is saved,
		// and every value is sanitized as read and kept only if it is one of the pieces' own names.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$pick = isset( $_GET['pieces'] ) ? array_intersect( array_map( 'sanitize_key', (array) wp_unslash( $_GET['pieces'] ) ), array_keys( $all ) ) : DoctorX_Hardening_Server_Rules::default_pieces();
		echo '<h2 id="drx-rules">' . esc_html__( 'Lines for your web server', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'WordPress cannot change the web server itself. Choose what you want, then copy the lines (or download them) and give them to your web host. Each piece says how to undo it. Nothing here turns away a search engine or an AI answer engine. The AI training piece is left unticked until you tick it.', 'doctorx-hardening' ) . '</p>';
		self::lines_note();
		echo '<form method="get" action="' . esc_url( admin_url( 'options-general.php' ) ) . '#drx-rules"><input type="hidden" name="page" value="' . esc_attr( DoctorX_Hardening_Admin::SLUG ) . '"><input type="hidden" name="tab" value="' . esc_attr( self::TAB ) . '"><fieldset><legend class="screen-reader-text">' . esc_html__( 'Pieces', 'doctorx-hardening' ) . '</legend>';
		foreach ( $all as $k => $p ) {
			echo '<p><label><input type="checkbox" name="pieces[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( $k, $pick, true ), true, false ) . '> <strong>' . esc_html( $p[0] ) . '</strong></label><br><span class="description">' . esc_html( $p[1] ) . '</span></p>';
		}
		echo '</fieldset><p><button class="button">' . esc_html__( 'Show the lines', 'doctorx-hardening' ) . '</button></p></form>';
		$ng   = DoctorX_Hardening_Server_Rules::nginx( $pick );
		$ap   = DoctorX_Hardening_Server_Rules::apache( $pick );
		$show = array(
			'doctorx-nginx-http.conf'      => array( __( 'nginx: in the http { } block', 'doctorx-hardening' ), $ng['http'] ),
			'doctorx-nginx-server.conf'    => array( __( 'nginx: in this site\'s server { } block', 'doctorx-hardening' ), $ng['server'] ),
			'doctorx-htaccess.txt'         => array( __( 'Apache: at the top of the site\'s .htaccess', 'doctorx-hardening' ), $ap['htaccess'] ),
			'doctorx-uploads-htaccess.txt' => array( __( 'Apache: wp-content/uploads/.htaccess', 'doctorx-hardening' ), $ap['uploads'] ),
		);
		if ( in_array( 'proxy_ssl', $pick, true ) ) {
			$show['doctorx-wp-config-lines.txt'] = array( __( 'wp-config.php', 'doctorx-hardening' ), DoctorX_Hardening_Server_Rules::wp_config_lines() );
		}
		foreach ( array_merge( $ng['files'], $ap['files'] ) as $name => $text ) {
			$show[ $name ] = array( $name, $text );
		}
		$i = 0;
		foreach ( $show as $file => $what ) {
			if ( '' === trim( (string) $what[1] ) ) {
				continue;
			}
			++$i;
			echo '<h3><label for="drx-rules-' . (int) $i . '">' . esc_html( $what[0] ) . '</label></h3><textarea id="drx-rules-' . (int) $i . '" class="code" rows="8" readonly>' . esc_textarea( (string) $what[1] ) . '</textarea>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_guard_rules_dl"><input type="hidden" name="file" value="' . esc_attr( $file ) . '">';
			foreach ( $pick as $p ) {
				echo '<input type="hidden" name="pieces[]" value="' . esc_attr( $p ) . '">';
			}
			wp_nonce_field( 'drxh_guard_rules_dl' );
			/* translators: %s: file name */
			echo '<p><button class="button">' . esc_html( sprintf( __( 'Download %s', 'doctorx-hardening' ), $file ) ) . '</button></p></form>';
		}
	}
}
