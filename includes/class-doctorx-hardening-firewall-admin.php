<?php
/**
 * Settings → Hardening → Firewall (0.20.0).
 *
 * On a network the firewall is one for every site: only a network administrator changes it, from the settings
 * screen of any site; a site's own administrator sees where it stands.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/**
 * The Firewall tab.
 */
final class DoctorX_Hardening_Firewall_Admin {

	/** The tab's name in the address. */
	const TAB = 'firewall';

	/** The buttons of the screen. */
	const DOES = array( 'save', 'early', 'unearly', 'block', 'unblock', 'unblock_ip', 'trust_ip', 'clear_log' );

	public static function init() {
		foreach ( self::DOES as $do ) {
			add_action( 'admin_post_drxh_fw_' . $do, array( __CLASS__, 'do_' . $do ) );
		}
	}

	/**
	 * The tab's address.
	 *
	 * @param array $args More of the address.
	 * @return string
	 */
	public static function url( array $args = array() ) {
		return add_query_arg(
			array_merge(
				array(
					'page' => DoctorX_Hardening_Admin::SLUG,
					'tab'  => self::TAB,
				),
				$args
			),
			admin_url( 'options-general.php' )
		);
	}

	/** @return bool The person may change the firewall (on a network: a network administrator). */
	public static function may_change() {
		return current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' );
	}

	/**
	 * Before each button: the right person, and the form came from this screen.
	 *
	 * @param string $do Button.
	 */
	private static function guard( $do ) {
		if ( ! self::may_change() ) {
			wp_die( esc_html__( 'You do not have permission to change the firewall.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_fw_' . $do );
	}

	/**
	 * Back to the screen with a message.
	 *
	 * @param string $msg    Message.
	 * @param string $state  success, warning, error or info.
	 * @param string $manual Lines to add by hand ('' none).
	 */
	private static function back( $msg, $state = 'success', $manual = '' ) {
		DoctorX_Hardening_Hold::put_for(
			get_current_user_id(),
			'fw_msg',
			array(
				'msg'    => (string) $msg,
				'state'  => (string) $state,
				'manual' => (string) $manual,
			),
			5 * MINUTE_IN_SECONDS
		);
		wp_safe_redirect( self::url() . '#drx-fw-top' );
		exit;
	}

	/**
	 * A text field of the form sent, sanitized as it is read.
	 *
	 * @param string $name Field.
	 * @return string
	 */
	private static function field( $name ) {
		return sanitize_text_field( (string) filter_input( INPUT_POST, $name, FILTER_UNSAFE_RAW ) );
	}

	/**
	 * A field of the form sent with one entry on each line, sanitized as it is read.
	 *
	 * @param string $name Field.
	 * @return string
	 */
	private static function lines( $name ) {
		return sanitize_textarea_field( (string) filter_input( INPUT_POST, $name, FILTER_UNSAFE_RAW ) );
	}

	/**
	 * A list field of the form sent.
	 *
	 * @param string $name Field.
	 * @return array
	 */
	private static function fields( $name ) {
		$got = filter_input( INPUT_POST, $name, FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
		return is_array( $got ) ? map_deep( $got, 'sanitize_text_field' ) : array();
	}

	/* ------------------------------------------------------------------ buttons */

	/** Save the settings. */
	public static function do_save() {
		self::guard( 'save' );
		$was   = DoctorX_Hardening_Firewall::settings();
		$mode  = sanitize_key( self::field( 'drxh_fw_mode' ) );
		$rules = array();
		$shown = array_map( 'sanitize_key', self::fields( 'drxh_fw_rules_shown' ) );
		$on    = array_map( 'sanitize_key', self::fields( 'drxh_fw_rules_on' ) );
		foreach ( $shown as $id ) {
			if ( ! in_array( $id, $on, true ) ) {
				$rules[ $id ] = 1;
			}
		}
		$limits = array();
		$n      = self::fields( 'drxh_fw_limit_n' );
		$act    = self::fields( 'drxh_fw_limit_act' );
		foreach ( DoctorX_Hardening_Firewall::LIMITS as $k ) {
			$limits[ $k ] = array(
				isset( $n[ $k ] ) ? absint( $n[ $k ] ) : 0,
				isset( $act[ $k ] ) ? sanitize_key( $act[ $k ] ) : 'off',
			);
		}
		DoctorX_Hardening_Firewall::save(
			array(
				'mode'        => $mode,
				'rules_off'   => $rules,
				'limits'      => $limits,
				'block_secs'  => (int) round( (float) self::field( 'drxh_fw_block_hours' ) * HOUR_IN_SECONDS ),
				'block_fake'  => '1' === self::field( 'drxh_fw_block_fake' ) ? 1 : 0,
				'bad_post'    => '1' === self::field( 'drxh_fw_bad_post' ) ? 1 : 0,
				'country_cf'  => '1' === self::field( 'drxh_fw_country_cf' ) ? 1 : 0,
				'shared'      => 0,
				'banned_urls' => self::lines( 'drxh_fw_banned_urls' ),
				'allowed404'  => self::lines( 'drxh_fw_allowed404' ),
				'post_ok'     => self::lines( 'drxh_fw_post_ok' ),
				'burst_n'     => absint( self::field( 'drxh_fw_burst_n' ) ),
				'burst_secs'  => absint( self::field( 'drxh_fw_burst_min' ) ) * MINUTE_IN_SECONDS,
			)
		);
		if ( class_exists( 'DoctorX_Hardening_Drop_List' ) ) {
			$drop = '1' === self::field( 'drxh_fw_drop' );
			$sw   = is_multisite() && ! is_main_site();
			if ( $sw ) {
				switch_to_blog( get_main_site_id() );
			}
			if ( $drop !== DoctorX_Hardening_Drop_List::on() ) {
				DoctorX_Hardening_Drop_List::set( $drop );
			}
			if ( $sw ) {
				restore_current_blog();
			}
		}
		$s = DoctorX_Hardening_Firewall::settings();
		if ( 'off' !== $s['mode'] ) {
			DoctorX_Hardening_Firewall::install();
			DoctorX_Hardening_Firewall::ensure();
		} else {
			DoctorX_Hardening_Firewall::write_config();
		}
		$words = array(
			'off'      => __( 'The firewall is off. Nothing is checked or refused.', 'doctorx-hardening' ),
			'learning' => __( 'Saved. The firewall is learning: it refuses nothing and writes down what it would have refused.', 'doctorx-hardening' ),
			'protect'  => __( 'Saved. The firewall protects the website.', 'doctorx-hardening' ),
		);
		$msg = $was['mode'] === $s['mode'] ? __( 'Saved.', 'doctorx-hardening' ) : $words[ $s['mode'] ];
		self::back( $msg );
	}

	/** Run before WordPress. */
	public static function do_early() {
		self::guard( 'early' );
		$r = DoctorX_Hardening_Firewall::install_early();
		self::back( $r['msg'], $r['ok'] ? 'success' : 'warning', $r['manual'] );
	}

	/** Stop running before WordPress. */
	public static function do_unearly() {
		self::guard( 'unearly' );
		$r = DoctorX_Hardening_Firewall::remove_early();
		self::back( $r['msg'], $r['ok'] ? 'success' : 'warning' );
	}

	/** Add a block. */
	public static function do_block() {
		self::guard( 'block' );
		$hours = (float) self::field( 'drxh_fw_hours' );
		$r     = DoctorX_Hardening_Firewall::block( sanitize_key( self::field( 'drxh_fw_kind' ) ), sanitize_text_field( self::field( 'drxh_fw_value' ) ), $hours > 0 ? (int) round( $hours * HOUR_IN_SECONDS ) : 0, self::field( 'drxh_fw_why' ) );
		self::back( is_wp_error( $r ) ? $r->get_error_message() : __( 'Blocked.', 'doctorx-hardening' ), is_wp_error( $r ) ? 'error' : 'success' );
	}

	/** Remove a block made by hand. */
	public static function do_unblock() {
		self::guard( 'unblock' );
		$ok = DoctorX_Hardening_Firewall::unblock_id( sanitize_key( self::field( 'drxh_fw_id' ) ) );
		self::back( $ok ? __( 'The block was removed.', 'doctorx-hardening' ) : __( 'That block was already gone.', 'doctorx-hardening' ), $ok ? 'success' : 'info' );
	}

	/** Unblock an address from the log. */
	public static function do_unblock_ip() {
		self::guard( 'unblock_ip' );
		$ip = DoctorX_Hardening_Firewall_Engine::plain( sanitize_text_field( self::field( 'drxh_fw_ip' ) ) );
		$r  = DoctorX_Hardening_Firewall::unblock_address( $ip );
		if ( $r['ranges'] ) {
			/* translators: 1: an address, 2: blocked ranges */
			self::back( sprintf( __( '%1$s is still inside a blocked range: %2$s. Remove that block below, or use "Never block this address".', 'doctorx-hardening' ), $ip, implode( ', ', $r['ranges'] ) ), 'warning' );
		}
		self::back(
			$r['lifted']
				/* translators: %s: an address */
				? sprintf( __( '%s is no longer blocked.', 'doctorx-hardening' ), $ip )
				/* translators: %s: an address */
				: sprintf( __( '%s was not blocked any more. A rule can still refuse a single request from it.', 'doctorx-hardening' ), $ip ),
			$r['lifted'] ? 'success' : 'info'
		);
	}

	/** Put an address from the log on the trusted list. */
	public static function do_trust_ip() {
		self::guard( 'trust_ip' );
		$ip = DoctorX_Hardening_Firewall_Engine::plain( sanitize_text_field( self::field( 'drxh_fw_ip' ) ) );
		if ( '' === $ip ) {
			self::back( __( 'That is not an address.', 'doctorx-hardening' ), 'error' );
		}
		DoctorX_Hardening_Firewall::trust( $ip );
		DoctorX_Hardening_Firewall::unblock_address( $ip );
		/* translators: %s: an address */
		self::back( sprintf( __( '%s is on the trusted list now (Sign-in and server). It is never blocked; what it would have met is still written in the log. Take it off that list to undo this.', 'doctorx-hardening' ), $ip ) );
	}

	/** Empty the log. */
	public static function do_clear_log() {
		self::guard( 'clear_log' );
		DoctorX_Hardening_Firewall_Log::clear();
		self::back( __( 'The log is empty.', 'doctorx-hardening' ) );
	}

	/* ------------------------------------------------------------------ the screen */

	/**
	 * A button in its own small form.
	 *
	 * @param string $do     Button.
	 * @param string $label  Its words.
	 * @param array  $hidden More fields.
	 * @param string $class  primary, secondary or link.
	 */
	private static function button( $do, $label, array $hidden = array(), $class = 'secondary' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="drx-fw-inline">';
		echo '<input type="hidden" name="action" value="' . esc_attr( 'drxh_fw_' . $do ) . '">';
		wp_nonce_field( 'drxh_fw_' . $do );
		foreach ( $hidden as $k => $v ) {
			echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">';
		}
		if ( 'link' === $class ) {
			echo '<button type="submit" class="button-link">' . esc_html( $label ) . '</button>';
		} else {
			echo '<button type="submit" class="' . esc_attr( 'button button-' . $class ) . '">' . esc_html( $label ) . '</button>';
		}
		echo '</form>';
	}

	/**
	 * A date and time in the site's format.
	 *
	 * @param int $t Time.
	 * @return string
	 */
	private static function when( $t ) {
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $t );
	}

	/** Settings → Hardening → Firewall. */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		DoctorX_Hardening_Firewall::seen_here(); // This page is a web request: note how PHP runs here, for the command line.
		$s      = DoctorX_Hardening_Firewall::settings();
		$change = self::may_change();
		echo '<div id="drx-fw-top" class="drx-fw-card">';
		$msg = DoctorX_Hardening_Hold::take_for( get_current_user_id(), 'fw_msg' );
		if ( is_array( $msg ) ) {
			echo '<div class="notice notice-' . esc_attr( in_array( $msg['state'], array( 'success', 'warning', 'error', 'info' ), true ) ? $msg['state'] : 'info' ) . '" id="drx-fw-msg" role="status"><p>' . esc_html( $msg['msg'] ) . '</p>';
			if ( ! empty( $msg['manual'] ) ) {
				echo '<pre class="drx-fw-pre" id="drx-fw-manual">' . esc_html( $msg['manual'] ) . '</pre>';
			}
			echo '</div>';
		}
		echo '<h2>' . esc_html__( 'Firewall', 'doctorx-hardening' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'The firewall looks at each request before your website answers it, and refuses attacks, requests from blocked addresses and visitors who ask too fast. It is off until you switch it on. Learning mode refuses nothing and writes down what it would have refused, so you can check it first.', 'doctorx-hardening' ) . '</p>';
		if ( ! $change ) {
			echo '<p class="notice notice-info inline" id="drx-fw-network"><span>' . esc_html__( 'This firewall protects every site of the network. Only a network administrator can change it.', 'doctorx-hardening' ) . '</span></p>';
		}
		self::status( $s, $change );
		if ( $change ) {
			self::settings_form( $s );
		}
		self::blocks( $change );
		self::log( $change );
		echo '</div>';
	}

	/**
	 * Where the firewall stands and where it runs.
	 *
	 * @param array $s      Settings.
	 * @param bool  $change The person may change it.
	 */
	private static function status( array $s, $change ) {
		$modes = array(
			'off'      => __( 'Off', 'doctorx-hardening' ),
			'learning' => __( 'Learning (refuses nothing)', 'doctorx-hardening' ),
			'protect'  => __( 'Protecting', 'doctorx-hardening' ),
		);
		$where = array(
			'early'  => __( 'Before WordPress (the early file). Attacks are refused before any plugin starts.', 'doctorx-hardening' ),
			'mu'     => __( 'Inside WordPress, before other plugins (the must-use loader).', 'doctorx-hardening' ),
			'plugin' => __( 'Inside WordPress, when this plugin starts. Some plugins started before it.', 'doctorx-hardening' ),
		);
		$how = DoctorX_Hardening_Firewall::running();
		$st  = DoctorX_Hardening_Firewall::state();
		echo '<h3 id="drx-fw-status">' . esc_html__( 'Where It Stands', 'doctorx-hardening' ) . '</h3>';
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Mode', 'doctorx-hardening' ) . '</th><td id="drx-fw-mode-now"><strong>' . esc_html( $modes[ $s['mode'] ] ) . '</strong></td></tr>';
		if ( 'off' !== $s['mode'] ) {
			echo '<tr><th scope="row">' . esc_html__( 'Runs', 'doctorx-hardening' ) . '</th><td id="drx-fw-runs">' . esc_html( isset( $where[ $how ] ) ? $where[ $how ] : __( 'Not on this page: it starts with the next request.', 'doctorx-hardening' ) ) . '</td></tr>';
			$missing = DoctorX_Hardening_Firewall::missing();
			if ( $missing ) {
				echo '<tr><th scope="row">' . esc_html__( 'Missing', 'doctorx-hardening' ) . '</th><td id="drx-fw-missing"><ul><li>' . implode( '</li><li>', array_map( 'esc_html', $missing ) ) . '</li></ul><p class="description">' . esc_html__( 'Saving the settings puts the files back.', 'doctorx-hardening' ) . '</p></td></tr>';
			}
		}
		$early = isset( $st['early'] ) && is_array( $st['early'] ) ? $st['early'] : array();
		echo '<tr><th scope="row">' . esc_html__( 'Before WordPress', 'doctorx-hardening' ) . '</th><td id="drx-fw-early">';
		if ( ! empty( $s['early'] ) && ! empty( $early['kind'] ) ) {
			if ( 'manual' === $early['kind'] ) {
				echo '<p>' . esc_html__( 'Asked for, but the PHP settings file could not be written. Add these lines to the server settings by hand:', 'doctorx-hardening' ) . '</p>';
				echo '<pre class="drx-fw-pre">' . esc_html( DoctorX_Hardening_Firewall::manual_lines( DoctorX_Hardening_Firewall::boot_file() ) ) . '</pre>';
			} else {
				/* translators: %s: a file path */
				echo '<p>' . esc_html( sprintf( __( 'Set up in %s.', 'doctorx-hardening' ), (string) $early['file'] ) ) . '</p>';
				if ( 'user_ini' === $early['kind'] && 'early' !== $how ) {
					echo '<p class="description">' . esc_html__( 'PHP reads that file again within five minutes. Until then the firewall runs inside WordPress.', 'doctorx-hardening' ) . '</p>';
				}
				if ( '' !== (string) $early['prev'] ) {
					/* translators: %s: a file path */
					echo '<p class="description">' . esc_html( sprintf( __( 'The file PHP ran before ours is still run after it: %s', 'doctorx-hardening' ), (string) $early['prev'] ) ) . '</p>';
				}
				if ( ! empty( $early['backup'] ) ) {
					/* translators: %s: a file path */
					echo '<p class="description">' . esc_html( sprintf( __( 'A copy of the file as it was is kept in %s (from its second line).', 'doctorx-hardening' ), (string) $early['backup'] ) ) . '</p>';
				}
			}
			if ( $change ) {
				self::button( 'unearly', __( 'Stop running before WordPress', 'doctorx-hardening' ) );
			}
		} else {
			echo '<p>' . esc_html__( 'Not set up. The firewall runs inside WordPress, before other plugins. Running it before WordPress also stops attacks on files that do not load WordPress, and costs less for each refused request.', 'doctorx-hardening' ) . '</p>';
			$api = DoctorX_Hardening_Firewall::server_api();
			$t   = DoctorX_Hardening_Firewall::early_target();
			if ( '' === $api ) {
				echo '<p class="description">' . esc_html__( 'How PHP runs here is learned from the first page seen with the firewall on. Until then the line goes to .user.ini.', 'doctorx-hardening' ) . '</p>';
			}
			/* translators: %s: a file path */
			echo '<p class="description">' . esc_html( sprintf( __( 'The button names the early file in %s and keeps a copy of that file first. A file PHP already runs first (another firewall\'s) is run after ours. On nginx, or when that file cannot be written, the screen shows the lines to add by hand.', 'doctorx-hardening' ), $t['file'] ) ) . '</p>';
			if ( $change && 'off' !== $s['mode'] ) {
				self::button( 'early', __( 'Run before WordPress', 'doctorx-hardening' ), array(), 'primary' );
			} elseif ( $change ) {
				echo '<p class="description">' . esc_html__( 'Switch the firewall on first.', 'doctorx-hardening' ) . '</p>';
			}
		}
		echo '</td></tr>';
		$src   = DoctorX_Hardening_Firewall::country_source();
		$words = array(
			'cf'   => __( 'Countries are read from Cloudflare\'s country header.', 'doctorx-hardening' ),
			'mmdb' => __( 'Countries are read from the city database on this server (Where visitors come from, or the activity record).', 'doctorx-hardening' ),
			'none' => __( 'No country source: country blocks do nothing until the city database is downloaded (Where visitors come from), or Cloudflare\'s header is used below.', 'doctorx-hardening' ),
		);
		echo '<tr><th scope="row">' . esc_html__( 'Countries', 'doctorx-hardening' ) . '</th><td id="drx-fw-country-src">' . esc_html( $words[ $src ] ) . ' ' . esc_html__( 'No country is blocked unless you block it below.', 'doctorx-hardening' ) . '</td></tr>';
		echo '</table>';
	}

	/**
	 * The settings form.
	 *
	 * @param array $s Settings.
	 */
	private static function settings_form( array $s ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-fw-form">';
		echo '<input type="hidden" name="action" value="drxh_fw_save">';
		wp_nonce_field( 'drxh_fw_save' );
		echo '<h3>' . esc_html__( 'Mode', 'doctorx-hardening' ) . '</h3><fieldset id="drx-fw-mode"><legend class="screen-reader-text">' . esc_html__( 'Mode', 'doctorx-hardening' ) . '</legend>';
		$modes = array(
			'off'      => array( __( 'Off', 'doctorx-hardening' ), __( 'Nothing is checked. The firewall\'s files stay, doing nothing.', 'doctorx-hardening' ) ),
			'learning' => array( __( 'Learning', 'doctorx-hardening' ), __( 'Every check runs, nothing is refused. What would have been refused is in the log below.', 'doctorx-hardening' ) ),
			'protect'  => array( __( 'Protect', 'doctorx-hardening' ), __( 'Attacks and blocked visitors are refused with a short page and a reference number.', 'doctorx-hardening' ) ),
		);
		foreach ( $modes as $k => $m ) {
			echo '<p><label><input type="radio" name="drxh_fw_mode" value="' . esc_attr( $k ) . '"' . checked( $s['mode'], $k, false ) . '> <strong>' . esc_html( $m[0] ) . '</strong>: ' . esc_html( $m[1] ) . '</label></p>';
		}
		echo '<p class="description">' . esc_html__( 'Never blocked, whatever the mode: addresses on the trusted list (Sign-in and server), this server and private networks, Cloudflare\'s own addresses on a site behind Cloudflare, and search and AI crawlers whose address was checked against the lists or names their makers publish (Google, Bing, OpenAI, Perplexity, Apple, DuckDuckGo, Yandex). What they would have met is written in the log. Anthropic publishes no such list, so its crawlers are counted as crawlers: never refused for their name, only slowed down past the crawler limit. Administrators who are signed in are never blocked; signed-in editors skip the rules on what they send, so saving posts, checkouts and searches are not refused.', 'doctorx-hardening' ) . '</p></fieldset>';

		echo '<h3>' . esc_html__( 'Rules', 'doctorx-hardening' ) . '</h3><p class="description">' . esc_html__( 'Untick a rule that refuses something your website needs. The log names the rule a request met.', 'doctorx-hardening' ) . '</p><div id="drx-fw-rules">';
		$by = array();
		foreach ( DoctorX_Hardening_Firewall_Engine::rules( array() ) as $r ) {
			if ( ! empty( $r['on'] ) ) {
				$by[ isset( $r['cat'] ) ? (string) $r['cat'] : 'cve' ][] = $r;
			}
		}
		$cats = self::cats();
		foreach ( $by as $cat => $rules ) {
			$off = 0;
			foreach ( $rules as $r ) {
				$off += isset( $s['rules_off'][ $r['id'] ] ) ? 1 : 0;
			}
			/* translators: 1: a category of rules, 2: number of rules, 3: number switched off */
			echo '<details><summary>' . esc_html( sprintf( __( '%1$s: %2$d rules, %3$d off', 'doctorx-hardening' ), isset( $cats[ $cat ] ) ? $cats[ $cat ] : $cat, count( $rules ), $off ) ) . '</summary><ul>';
			foreach ( $rules as $r ) {
				echo '<li><input type="hidden" name="drxh_fw_rules_shown[]" value="' . esc_attr( $r['id'] ) . '"><label><input type="checkbox" name="drxh_fw_rules_on[]" value="' . esc_attr( $r['id'] ) . '"' . checked( ! isset( $s['rules_off'][ $r['id'] ] ), true, false ) . '> <code>' . esc_html( $r['id'] ) . '</code> ' . esc_html( isset( $r['what'] ) ? (string) $r['what'] : '' ) . '</label></li>';
			}
			echo '</ul></details>';
		}
		echo '</div>';

		echo '<h3>' . esc_html__( 'Rate Limits', 'doctorx-hardening' ) . '</h3><p class="description">' . esc_html__( 'Requests from one address in one minute. "Slow down" answers with a short wait page while the minute lasts; "Block" refuses the address for the block time. Checked crawlers are never limited. All are off until you set them.', 'doctorx-hardening' ) . '</p>';
		echo '<table class="widefat striped" id="drx-fw-limits" style="max-width:760px"><thead><tr><th scope="col">' . esc_html__( 'What is counted', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'In a minute', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Then', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
		$labels = array(
			'all'  => __( 'All requests', 'doctorx-hardening' ),
			'hum'  => __( 'Requests from a visitor', 'doctorx-hardening' ),
			'cra'  => __( 'Requests from a crawler not checked', 'doctorx-hardening' ),
			'h4'   => __( '"Not found" answers to a visitor', 'doctorx-hardening' ),
			'c4'   => __( '"Not found" answers to a crawler not checked', 'doctorx-hardening' ),
			'scan' => __( 'Scanner-only addresses (the probe ban list)', 'doctorx-hardening' ),
		);
		$acts   = array(
			'off'      => __( 'Off', 'doctorx-hardening' ),
			'throttle' => __( 'Slow down', 'doctorx-hardening' ),
			'block'    => __( 'Block', 'doctorx-hardening' ),
		);
		foreach ( DoctorX_Hardening_Firewall::LIMITS as $k ) {
			$id = 'drx-fw-limit-' . $k;
			echo '<tr><td><label for="' . esc_attr( $id ) . '">' . esc_html( $labels[ $k ] ) . '</label></td><td><input type="number" min="0" max="100000" class="small-text" id="' . esc_attr( $id ) . '" name="drxh_fw_limit_n[' . esc_attr( $k ) . ']" value="' . esc_attr( (string) $s['limits'][ $k ][0] ) . '"></td><td><select name="drxh_fw_limit_act[' . esc_attr( $k ) . ']" aria-label="' . esc_attr( $labels[ $k ] ) . '">';
			foreach ( $acts as $a => $w ) {
				echo '<option value="' . esc_attr( $a ) . '"' . selected( $s['limits'][ $k ][1], $a, false ) . '>' . esc_html( $w ) . '</option>';
			}
			echo '</select></td></tr>';
		}
		echo '</tbody></table>';
		echo '<p><label for="drx-fw-block-hours">' . esc_html__( 'Block time, in hours', 'doctorx-hardening' ) . '</label> <input type="number" min="0.02" max="8760" step="any" class="small-text" id="drx-fw-block-hours" name="drxh_fw_block_hours" value="' . esc_attr( (string) round( $s['block_secs'] / HOUR_IN_SECONDS, 2 ) ) . '"> <span class="description">' . esc_html__( 'For limits set to Block, banned addresses, fake crawlers and bad forms. 24 is one day.', 'doctorx-hardening' ) . '</span></p>';

		echo '<h3>' . esc_html__( 'Lists and Switches', 'doctorx-hardening' ) . '</h3><table class="form-table" role="presentation">';
		$checks = array(
			'block_fake' => array( __( 'Block fake Google and Bing crawlers', 'doctorx-hardening' ), __( 'A visitor that says it is Googlebot or Bingbot, from an address that is not theirs (checked both ways by its name), is blocked for the block time.', 'doctorx-hardening' ) ),
			'bad_post'   => array( __( 'Block bad forms', 'doctorx-hardening' ), __( 'A form sent with no browser name and no page it came from is refused, and the address blocked for the block time. Machines that talk to your site (the scheduler, apps, payment notices to /wp-json/, admin-ajax.php, xmlrpc.php, wc-api) are not counted; add other addresses below.', 'doctorx-hardening' ) ),
			'country_cf' => array( __( 'Use Cloudflare\'s country header', 'doctorx-hardening' ), __( 'When the site is behind Cloudflare, read the country of a visitor from Cloudflare (only from Cloudflare\'s own addresses). Then country blocks work before WordPress too.', 'doctorx-hardening' ) ),
		);
		foreach ( $checks as $k => $c ) {
			echo '<tr><th scope="row">' . esc_html( $c[0] ) . '</th><td><label><input type="checkbox" name="' . esc_attr( 'drxh_fw_' . $k ) . '" value="1"' . checked( ! empty( $s[ $k ] ), true, false ) . '> ' . esc_html( $c[1] ) . '</label></td></tr>';
		}
		$lists = array(
			'banned_urls' => array( __( 'Banned addresses', 'doctorx-hardening' ), __( 'One path a line, with * for "anything", such as /wp-content/plugins/apikey/*. A visitor who asks for one is blocked for the block time.', 'doctorx-hardening' ) ),
			'allowed404'  => array( __( '"Not found" that never counts', 'doctorx-hardening' ), __( 'One path a line, with * for "anything". These are never counted against the "not found" limits.', 'doctorx-hardening' ) ),
			'post_ok'     => array( __( 'Forms that may come with no browser name', 'doctorx-hardening' ), __( 'One path a line, with * for "anything": addresses where an outside service posts without a browser name (a payment notice, for example).', 'doctorx-hardening' ) ),
		);
		foreach ( $lists as $k => $l ) {
			$id = 'drx-fw-' . str_replace( '_', '-', $k );
			echo '<tr><th scope="row"><label for="' . esc_attr( $id ) . '">' . esc_html( $l[0] ) . '</label></th><td><textarea rows="4" class="code" id="' . esc_attr( $id ) . '" name="' . esc_attr( 'drxh_fw_' . $k ) . '">' . esc_textarea( (string) $s[ $k ] ) . '</textarea><p class="description">' . esc_html( $l[1] ) . '</p></td></tr>';
		}
		echo '<tr><th scope="row">' . esc_html__( 'Alert', 'doctorx-hardening' ) . '</th><td><label>' . esc_html__( 'Send an alert when this many attacks are refused', 'doctorx-hardening' ) . ' <input type="number" min="1" max="100000" class="small-text" name="drxh_fw_burst_n" value="' . esc_attr( (string) $s['burst_n'] ) . '"></label> <label>' . esc_html__( 'in this many minutes', 'doctorx-hardening' ) . ' <input type="number" min="1" max="1440" class="small-text" name="drxh_fw_burst_min" value="' . esc_attr( (string) intdiv( (int) $s['burst_secs'], 60 ) ) . '"></label><p class="description">' . esc_html__( 'At most one alert in four hours. Alerts go where Hardening\'s other alerts go.', 'doctorx-hardening' ) . '</p></td></tr>';
		echo '</table>';

		echo '<h3 id="drx-fw-shared">' . esc_html__( 'DROP List', 'doctorx-hardening' ) . '</h3><table class="form-table" role="presentation">';
		if ( class_exists( 'DoctorX_Hardening_Drop_List' ) ) {
			$sw = is_multisite() && ! is_main_site();
			if ( $sw ) {
				switch_to_blog( get_main_site_id() );
			}
			$drop = DoctorX_Hardening_Drop_List::on();
			$ds   = DoctorX_Hardening_Drop_List::state();
			if ( $sw ) {
				restore_current_blog();
			}
			echo '<tr><th scope="row">' . esc_html__( 'Also block networks on the DROP list', 'doctorx-hardening' ) . '</th><td><label><input type="checkbox" name="drxh_fw_drop" value="1"' . checked( $drop, true, false ) . '> ' . esc_html__( 'Refuse requests from networks on the DROP list ("Don\'t Route Or Peer": networks taken over by criminals, which carry no honest traffic).', 'doctorx-hardening' ) . '</label>';
			echo '<p class="description">' . esc_html__( 'Off by default. When on, this website downloads the list itself from spamhaus.org once a day. A copy older than ten days is not used.', 'doctorx-hardening' ) . '</p>';
			if ( $drop && ! empty( $ds['at'] ) ) {
				/* translators: 1: number of networks, 2: a date */
				echo '<p class="description" id="drx-fw-drop-state">' . esc_html( sprintf( __( '%1$d networks, downloaded %2$s.', 'doctorx-hardening' ), isset( $ds['count'] ) ? (int) $ds['count'] : 0, self::when( (int) $ds['at'] ) ) ) . '</p>';
			}
			echo '<p class="description" id="drx-fw-drop-credit">' . esc_html__( 'DROP list by The Spamhaus Project, spamhaus.org', 'doctorx-hardening' ) . '</p></td></tr>';
		}
		echo '</table>';
		submit_button( __( 'Save', 'doctorx-hardening' ) );
		echo '</form>';
	}

	/** @return array Categories of rules in plain words. */
	private static function cats() {
		return array(
			'sql'       => __( 'SQL injection', 'doctorx-hardening' ),
			'xss'       => __( 'Cross-site scripting', 'doctorx-hardening' ),
			'traversal' => __( 'Path traversal and file inclusion', 'doctorx-hardening' ),
			'rce'       => __( 'Remote code and command patterns', 'doctorx-hardening' ),
			'upload'    => __( 'PHP uploads and double extensions', 'doctorx-hardening' ),
			'probe'     => __( 'Probes for backups, logs, secrets and installers', 'doctorx-hardening' ),
			'agent'     => __( 'Attack tools and attacks in headers', 'doctorx-hardening' ),
			'cve'       => __( 'Known plugin exploits', 'doctorx-hardening' ),
		);
	}

	/**
	 * Blocks made by hand.
	 *
	 * @param bool $change The person may change them.
	 */
	private static function blocks( $change ) {
		$kinds = array(
			'ip'      => __( 'Address or range', 'doctorx-hardening' ),
			'country' => __( 'Country', 'doctorx-hardening' ),
			'ua'      => __( 'Browser name', 'doctorx-hardening' ),
			'ref'     => __( 'Referring page', 'doctorx-hardening' ),
			'host'    => __( 'Host name', 'doctorx-hardening' ),
		);
		echo '<h3 id="drx-fw-blocks">' . esc_html__( 'Blocks', 'doctorx-hardening' ) . '</h3>';
		if ( $change ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="drx-fw-block-form"><input type="hidden" name="action" value="drxh_fw_block">';
			wp_nonce_field( 'drxh_fw_block' );
			echo '<p><label for="drx-fw-kind">' . esc_html__( 'Block', 'doctorx-hardening' ) . '</label> <select id="drx-fw-kind" name="drxh_fw_kind">';
			foreach ( $kinds as $k => $w ) {
				echo '<option value="' . esc_attr( $k ) . '">' . esc_html( $w ) . '</option>';
			}
			echo '</select> <label class="screen-reader-text" for="drx-fw-value">' . esc_html__( 'What to block', 'doctorx-hardening' ) . '</label><input type="text" class="regular-text" id="drx-fw-value" name="drxh_fw_value" placeholder="203.0.113.0/24"> ';
			echo '<label for="drx-fw-hours">' . esc_html__( 'for hours', 'doctorx-hardening' ) . '</label> <input type="number" min="0" step="any" class="small-text" id="drx-fw-hours" name="drxh_fw_hours" value="0"> ';
			echo '<label for="drx-fw-why">' . esc_html__( 'reason', 'doctorx-hardening' ) . '</label> <input type="text" id="drx-fw-why" name="drxh_fw_why" maxlength="200"> ';
			submit_button( __( 'Block', 'doctorx-hardening' ), 'secondary', 'submit', false );
			echo '</p><p class="description">' . esc_html__( '0 hours blocks until you remove it. An address: 203.0.113.7, a range: 203.0.113.0/24 or 203.0.113.1-203.0.113.9. A country: its two-letter code, such as FR. A browser name, referring page or host name: words it holds, or a pattern with * for "anything" (then it must match the whole name). Host names are known only after the firewall looked them up, a few minutes after an address is first seen.', 'doctorx-hardening' ) . '</p></form>';
		}
		$all = DoctorX_Hardening_Firewall::blocks();
		if ( ! $all ) {
			echo '<p id="drx-fw-blocks-none">' . esc_html__( 'Nothing is blocked by hand.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		uasort(
			$all,
			static function ( $a, $b ) {
				return (int) $b['at'] - (int) $a['at'];
			}
		);
		echo '<table class="widefat striped" id="drx-fw-blocks-table"><thead><tr><th scope="col">' . esc_html__( 'What', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Reason', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Until', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Made', 'doctorx-hardening' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Actions', 'doctorx-hardening' ) . '</span></th></tr></thead><tbody>';
		foreach ( $all as $id => $b ) {
			echo '<tr><td>' . esc_html( ( isset( $kinds[ $b['kind'] ] ) ? $kinds[ $b['kind'] ] : $b['kind'] ) . ': ' ) . '<code>' . esc_html( (string) $b['value'] ) . '</code></td><td>' . esc_html( (string) $b['why'] ) . '</td><td>' . esc_html( 0 === (int) $b['until'] ? __( 'Forever', 'doctorx-hardening' ) : self::when( (int) $b['until'] ) ) . '</td><td>' . esc_html( self::when( (int) $b['at'] ) . ( '' !== (string) $b['by'] ? ', ' . $b['by'] : '' ) ) . '</td><td>';
			if ( $change ) {
				self::button( 'unblock', __( 'Unblock', 'doctorx-hardening' ), array( 'drxh_fw_id' => (string) $id ), 'link' );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * The log of refused requests.
	 *
	 * @param bool $change The person may unblock.
	 */
	private static function log( $change ) {
		$reasons = DoctorX_Hardening_Firewall_Log::reasons();
		$why     = sanitize_key( (string) filter_input( INPUT_GET, 'fw_why', FILTER_UNSAFE_RAW ) );
		$why     = isset( $reasons[ $why ] ) || 'would' === $why ? $why : '';
		$rows    = DoctorX_Hardening_Firewall_Log::newest( 200, $why );
		echo '<h3 id="drx-fw-log">' . esc_html__( 'Refused Requests', 'doctorx-hardening' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'The newest first: about 2,000 lines are kept, none older than 14 days. No request body, cookie or password is written; values in the address that look secret are removed. A request from an address that is never blocked, or seen in learning mode, says "would have refused".', 'doctorx-hardening' ) . '</p>';
		echo '<form method="get" action="' . esc_url( admin_url( 'options-general.php' ) ) . '"><input type="hidden" name="page" value="' . esc_attr( DoctorX_Hardening_Admin::SLUG ) . '"><input type="hidden" name="tab" value="' . esc_attr( self::TAB ) . '"><label for="drx-fw-why-filter">' . esc_html__( 'Reason', 'doctorx-hardening' ) . '</label> <select id="drx-fw-why-filter" name="fw_why"><option value="">' . esc_html__( 'All', 'doctorx-hardening' ) . '</option><option value="would"' . selected( $why, 'would', false ) . '>' . esc_html__( 'Would have refused', 'doctorx-hardening' ) . '</option>';
		foreach ( $reasons as $k => $w ) {
			echo '<option value="' . esc_attr( $k ) . '"' . selected( $why, $k, false ) . '>' . esc_html( $w ) . '</option>';
		}
		echo '</select> ';
		submit_button( __( 'Show', 'doctorx-hardening' ), 'secondary', '', false );
		echo '</form>';
		if ( ! $rows ) {
			echo '<p id="drx-fw-log-none">' . esc_html__( 'Nothing refused yet.', 'doctorx-hardening' ) . '</p>';
			return;
		}
		$acts = array(
			'block'    => __( 'Refused', 'doctorx-hardening' ),
			'throttle' => __( 'Slowed down', 'doctorx-hardening' ),
			'would'    => __( 'Would have refused', 'doctorx-hardening' ),
		);
		echo '<table class="widefat striped drx-fw-log" id="drx-fw-log-table"><thead><tr><th scope="col">' . esc_html__( 'Time', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Address', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Country', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Request', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Reason', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Browser', 'doctorx-hardening' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Actions', 'doctorx-hardening' ) . '</span></th></tr></thead><tbody>';
		$cc = array();
		foreach ( $rows as $row ) {
			$ip = (string) $row['ip'];
			if ( ! isset( $cc[ $ip ] ) ) {
				$cc[ $ip ] = '' !== (string) $row['cc'] ? (string) $row['cc'] : DoctorX_Hardening_Firewall::country( $ip );
			}
			$reason = DoctorX_Hardening_Firewall_Log::reason_label( (string) $row['why'] ) . ( '' !== (string) $row['r'] ? ' (' . $row['r'] . ')' : '' );
			$act    = isset( $acts[ $row['a'] ] ) ? $acts[ $row['a'] ] : (string) $row['a'];
			echo '<tr><td>' . esc_html( self::when( (int) $row['t'] ) ) . '</td><td><code>' . esc_html( $ip ) . '</code></td><td>' . esc_html( $cc[ $ip ] ) . '</td><td>' . esc_html( (string) $row['m'] ) . ' <code>' . esc_html( (string) $row['p'] ) . '</code></td><td><strong>' . esc_html( $act ) . '</strong>: ' . esc_html( $reason ) . ( '' !== (string) $row['w'] ? '<br><span class="description">' . esc_html( (string) $row['w'] ) . '</span>' : '' ) . '<br><span class="description">' . esc_html( '#' . (int) $row['id'] ) . '</span></td><td>' . esc_html( mb_substr( (string) $row['ua'], 0, 80 ) ) . '</td><td>';
			if ( $change && '' !== $ip ) {
				self::button( 'unblock_ip', __( 'Unblock this address', 'doctorx-hardening' ), array( 'drxh_fw_ip' => $ip ), 'link' );
				echo '<br>';
				self::button( 'trust_ip', __( 'Never block this address', 'doctorx-hardening' ), array( 'drxh_fw_ip' => $ip ), 'link' );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		if ( $change ) {
			self::button( 'clear_log', __( 'Empty the log', 'doctorx-hardening' ) );
		}
	}
}
