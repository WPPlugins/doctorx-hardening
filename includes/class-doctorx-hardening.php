<?php
/**
 * The protections. Each one closes a door WordPress leaves ajar by default, and each can be
 * switched off on Settings → Hardening. None of them limit what a signed-in user can do.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening {

	const OPTION = 'doctorx_hardening';

	/**
	 * Every setting. The switches are on when nothing has been saved yet; the security contact
	 * starts empty (there is no file until you give one).
	 */
	public static function defaults() {
		return array(
			'hide_users'     => 1,
			'author_lookups' => 1,
			'language_paths' => 1,
			'rest_index'     => 1,
			'two_step'       => 1,
			'sec_contact'    => '',
			'sec_contact2'   => '',
			'sec_policy'     => '',
		);
	}

	/** @return string[] The settings that are switches (the others are text). */
	public static function switches() {
		return array( 'hide_users', 'author_lookups', 'language_paths', 'rest_index', 'two_step' );
	}

	/** The saved choices, with anything missing filled in from the defaults. */
	public static function settings() {
		$saved = get_option( self::OPTION, array() );
		$saved = is_array( $saved ) ? array_intersect_key( $saved, self::defaults() ) : array();
		return array_merge( self::defaults(), $saved );
	}

	/**
	 * Was "author_lookups" left off for a person to decide? The saved row says so itself, with one
	 * more entry ('left_for_you') that is no setting: DoctorX's own installer switched the plugin
	 * on (see DoctorX_Hardening_Admin::activated()). The first save of the settings screen keeps
	 * only what the form holds, and the entry is gone.
	 *
	 * @return bool
	 */
	public static function left_for_you() {
		$saved = get_option( self::OPTION, null );
		return is_array( $saved ) && ! empty( $saved['left_for_you'] ) && empty( $saved['author_lookups'] );
	}

	public static function is_on( $key ) {
		$settings = self::settings();
		return ! empty( $settings[ $key ] );
	}

	/** The mark that the names of earlier versions were moved to this plugin's own prefix (one autoloaded row). */
	const NAMES = 'doctorx_hardening_names';

	/** Account keys of earlier versions and their names now (two-step sign-in, emailed codes, the record's last visit). */
	const OLD_META = array(
		'_drx_h_totp'           => '_drxh_totp',
		'_drx_h_totp_on'        => '_drxh_totp_on',
		'_drx_h_totp_last'      => '_drxh_totp_last',
		'_drx_h_totp_codes'     => '_drxh_totp_codes',
		'_drx_h_totp_pending'   => '_drxh_totp_pending',
		'_drx_h_totp_fails'     => '_drxh_totp_fails',
		'_drx_h_totp_told'      => '_drxh_totp_told',
		'_drx_h_totp_told_lock' => '_drxh_totp_told_lock',
		'_drx_h_mail_code'      => '_drxh_mail_code',
		'drx_activity_seen_id'  => 'drxh_activity_seen_id',
	);

	/** The activity record's table name before 0.6.7 (without the site's prefix). */
	const OLD_TABLE = 'drx_activity';

	/**
	 * Once, before anything reads them: the account keys and the activity record's table of earlier versions get this
	 * plugin's own prefix (drxh_). The values stay as they are: two-step sign-in keeps working for everybody who has it.
	 * Asked on every request as one autoloaded option (no query once done). Moving twice at once (two requests) does
	 * no harm: each step looks first. If the database refuses to rename the table, the record keeps using it under its
	 * old name (the mark says so, see DoctorX_Hardening_Activity::table()), so no event is lost. The way back, before an
	 * earlier copy of the plugin is put in place: wp doctorx-hardening names-back (see names_back()).
	 */
	public static function rename_once() {
		if ( in_array( get_option( self::NAMES ), array( '1', 'kept-table' ), true ) ) {
			return;
		}
		update_option( self::NAMES, self::move_names( self::OLD_META ), true );
	}

	/**
	 * Move the account keys and the record's table from one set of names to the other.
	 *
	 * @param array $map Account keys, from => to. Its direction says which way the table goes.
	 * @return string '1' when the table has the name the map leads to (or there is none), 'kept-table' when the
	 *                database refused to rename it.
	 */
	private static function move_names( array $map ) {
		global $wpdb;
		$forward = isset( $map['_drx_h_totp'] );
		$from    = array_keys( $map );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$ids = array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT user_id FROM %i WHERE meta_key IN (' . implode( ',', array_fill( 0, count( $from ), '%s' ) ) . ')', array_merge( array( $wpdb->usermeta ), $from ) ) ) );
		foreach ( $map as $old => $new ) {
			$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_key = %s WHERE meta_key = %s", $new, $old ) );
		}
		foreach ( $ids as $id ) {
			wp_cache_delete( $id, 'user_meta' ); // A lasting object cache would keep the old names until it expires.
		}
		$old_t = $wpdb->prefix . self::OLD_TABLE;
		$new_t = $wpdb->prefix . DoctorX_Hardening_Activity::TABLE;
		$src   = $forward ? $old_t : $new_t;
		$dst   = $forward ? $new_t : $old_t;
		$has   = static function ( $t ) use ( $wpdb ) {
			return $t === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $t ) ) );
		};
		if ( $has( $src ) && ! $has( $dst ) ) {
			$wpdb->query( $wpdb->prepare( 'RENAME TABLE %i TO %i', $src, $dst ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- this plugin's own table, renamed once.
			if ( ! $has( $dst ) ) {
				return 'kept-table'; // The database refused: the record keeps its table where it is.
			}
		}
		// phpcs:enable
		return '1';
	}

	/**
	 * The way back (wp doctorx-hardening names-back): account keys and the record's table under the names of the
	 * versions before 0.6.7 again, and the mark gone. Meant for just before an earlier copy of the plugin is put in
	 * place, with this one switched off (the command does that): while this copy runs, it moves them again.
	 *
	 * @return string What became of the table: '1' moved back (or there was none), 'kept-table' refused.
	 */
	public static function names_back() {
		$sites = is_multisite() ? get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) : array( 0 );
		$done  = '1';
		foreach ( $sites as $site ) {
			if ( $site ) {
				switch_to_blog( (int) $site );
			}
			if ( 'kept-table' === self::move_names( array_flip( self::OLD_META ) ) ) {
				$done = 'kept-table';
			}
			delete_option( self::NAMES );
			if ( $site ) {
				restore_current_blog();
			}
		}
		return $done;
	}

	public static function init() {
		if ( self::is_on( 'hide_users' ) ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_list_from_visitors' ) );
			add_filter( 'rest_queried_resource_route', array( __CLASS__, 'no_user_route_link_for_visitors' ) );
		}
		if ( self::is_on( 'author_lookups' ) ) {
			// Priority 1: WordPress's own redirect_canonical() runs at 10 and would first send
			// ?author=1 on to /author/<username>/, giving the name away in the redirect itself.
			add_action( 'template_redirect', array( __CLASS__, 'no_author_lookups' ), 1 );
			add_filter( 'author_link', array( __CLASS__, 'author_link' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'no_author_sitemap' ), 10, 2 );
			add_filter( 'comment_class', array( __CLASS__, 'no_username_in_comment_class' ) );
		}
		if ( self::is_on( 'language_paths' ) ) {
			add_filter( 'do_redirect_guess_404_permalink', array( __CLASS__, 'no_guess_for_language_paths' ) );
		}
		if ( self::is_on( 'rest_index' ) ) {
			add_filter( 'rest_index', array( __CLASS__, 'no_route_list_for_visitors' ), 99 );
			add_filter( 'rest_namespace_index', array( __CLASS__, 'no_route_list_for_visitors' ), 99 );
		}
		if ( self::is_on( 'two_step' ) && DoctorX_Hardening_Two_Step::available() ) {
			DoctorX_Hardening_Two_Step::init();
		} elseif ( is_admin() ) {
			// Switched off for everybody, or not offered here (a multisite network): somebody who had
			// set it up still reads on their profile why no code is asked.
			add_action( 'show_user_profile', array( 'DoctorX_Hardening_Two_Step', 'profile_note' ) );
			add_action( 'edit_user_profile', array( 'DoctorX_Hardening_Two_Step', 'profile_note' ) );
		}
		DoctorX_Hardening_Security_Txt::init();
		// People who relied on the second step are told when it is switched off for everybody. The
		// first time the settings are ever saved WordPress adds the row instead of updating it, and
		// says so through another hook: both are listened to.
		add_action( 'update_option_' . self::OPTION, array( __CLASS__, 'settings_changed' ), 10, 2 );
		add_action( 'add_option_' . self::OPTION, array( __CLASS__, 'settings_added' ), 10, 2 );
	}

	/**
	 * The settings were saved for the first time. Until then every switch was on.
	 *
	 * @param string $option The option's name.
	 * @param mixed  $value  What is saved now.
	 */
	public static function settings_added( $option, $value ) {
		self::settings_changed( self::defaults(), $value );
	}

	/**
	 * The settings were saved. When "Offer two-step sign-in" went from on to off, everybody
	 * who had it on (and the site's administration address) is told: from now on their
	 * password alone signs them in.
	 *
	 * @param mixed $old What was saved before.
	 * @param mixed $new What is saved now.
	 */
	public static function settings_changed( $old, $new ) {
		$was = ! is_array( $old ) || ! array_key_exists( 'two_step', $old ) || ! empty( $old['two_step'] );
		$is  = ! is_array( $new ) || ! array_key_exists( 'two_step', $new ) || ! empty( $new['two_step'] );
		if ( $was !== $is ) {
			/**
			 * Two-step sign-in was offered to everybody (true) or stopped for everybody (false) on the settings screen.
			 *
			 * @param bool $is Offered now.
			 */
			do_action( 'doctorx_hardening_two_step_offered', $is );
		}
		if ( $was && ! $is ) {
			$who  = wp_get_current_user();
			$done = DoctorX_Hardening_Two_Step::tell_stopped(
				$who && $who->exists()
					/* translators: %s: name of the person who switched it off */
					? sprintf( __( 'It was switched off for everybody on Settings → Hardening, by %s.', 'doctorx-hardening' ), $who->display_name )
					: __( 'It was switched off for everybody in the site\'s settings.', 'doctorx-hardening' )
			);
			if ( $who && $who->exists() && is_array( $done ) && ( $done['told'] || $done['missed'] ) ) {
				// For the screen whoever saved comes back to: what became of telling people (see DoctorX_Hardening_Admin::stopped_notice()).
				DoctorX_Hardening_Hold::put_for( (int) $who->ID, 'stopped', $done, 10 * MINUTE_IN_SECONDS );
			}
		}
	}

	/**
	 * Does this viewer work on the site? WordPress's own test for showing the editor's extras:
	 * somebody who may edit posts, change the theme, or edit the entries of any kind the REST
	 * API shows (a role that edits only events, say).
	 *
	 * @return bool
	 */
	public static function works_on_site() {
		if ( current_user_can( 'edit_posts' ) || current_user_can( 'switch_themes' ) || current_user_can( 'manage_network_themes' ) ) {
			return true;
		}
		foreach ( get_post_types( array( 'show_in_rest' => true ), 'objects' ) as $type ) {
			if ( isset( $type->cap->edit_posts ) && current_user_can( $type->cap->edit_posts ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * /wp-json/ answers anybody with the full list of what the site can do: every address of
	 * every plugin, with its arguments. Each address still checks who is asking, but the list
	 * itself tells a stranger which plugins are installed and where to probe. People who work
	 * on the site (anyone who may edit posts or entries of another kind, and apps signed in as
	 * them) keep the full list, because the editor reads it. Everybody else, visitors and
	 * signed-in customers or subscribers alike, gets the same answer with the list left out:
	 * the site's name and address, and how an app can sign in, stay.
	 *
	 * Only the list is hidden. No address stops working, and somebody who already knows or
	 * guesses an address can still try it: a plugin can be detected in other ways.
	 *
	 * @param WP_REST_Response|mixed $response The answer to /wp-json/ or /wp-json/<namespace>.
	 * @return WP_REST_Response|mixed
	 */
	public static function no_route_list_for_visitors( $response ) {
		if ( ! ( $response instanceof WP_REST_Response ) || self::works_on_site() ) {
			return $response;
		}
		$data = $response->get_data();
		if ( ! is_array( $data ) ) {
			return $response;
		}
		/**
		 * Namespaces whose list stays open to everybody (for example one an outside app of yours
		 * discovers by itself). By default only the one WordPress uses to let other sites embed
		 * your posts, which every WordPress site has.
		 *
		 * @param string[] $namespaces Such as 'wc/store/v1'.
		 */
		$open = array_map( 'strval', (array) apply_filters( 'doctorx_hardening_open_rest_namespaces', array( 'oembed/1.0' ) ) );
		if ( isset( $data['namespace'] ) && in_array( (string) $data['namespace'], $open, true ) ) {
			return $response;
		}
		if ( isset( $data['routes'] ) && is_array( $data['routes'] ) ) {
			$keep = array();
			foreach ( $data['routes'] as $route => $about ) {
				// On the full index each address says which namespace it belongs to; the open ones stay.
				if ( ! isset( $data['namespace'] ) && is_array( $about ) && isset( $about['namespace'] ) && in_array( (string) $about['namespace'], $open, true ) ) {
					$keep[ $route ] = $about;
				}
			}
			$data['routes'] = $keep;
		}
		if ( isset( $data['namespaces'] ) ) {
			// "wp/v2" stays named (not listed): every WordPress site has it, and apps look for that name to
			// know they are talking to WordPress before they offer to sign in.
			$data['namespaces'] = array_values( array_intersect( array_map( 'strval', (array) $data['namespaces'] ), array_merge( $open, array( 'wp/v2' ) ) ) );
		}
		$response->set_data( $data );
		return $response;
	}

	/** The list of accounts (/wp-json/wp/v2/users) is for people who are signed in, not the open web. */
	public static function hide_user_list_from_visitors( $endpoints ) {
		if ( ! is_array( $endpoints ) || is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( (string) $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * An author's page links its REST twin (/wp-json/wp/v2/users/<id>) in the head and in a Link header. With the
	 * account list hidden that address answers "not found" to visitors (and crawlers), and the number gives the
	 * account away: no link then. Signed-in people keep it, as they keep the address.
	 *
	 * @param string $route The REST route of what this page shows ('' for none).
	 * @return string
	 */
	public static function no_user_route_link_for_visitors( $route ) {
		if ( is_user_logged_in() ) {
			return $route;
		}
		return 0 === strpos( (string) $route, '/wp/v2/users' ) ? '' : $route;
	}

	/**
	 * ?author=1 and /author/<name>/ give away account names. Send them home, whether or not the
	 * account exists, so the answer itself does not tell anyone which names are real.
	 */
	public static function no_author_lookups() {
		if ( is_admin() ) {
			return;
		}
		// A visitor's address (no form, nobody signed in): only whether ?author or ?author_name is there; no value is read.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$asked = isset( $_GET['author'] ) || isset( $_GET['author_name'] );
		if ( $asked || is_author() || '' !== (string) get_query_var( 'author_name' ) || ! empty( get_query_var( 'author' ) ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/** Author pages are gone, so links to them point home instead of spelling out the username. */
	public static function author_link( $link ) {
		return is_admin() ? $link : home_url( '/' );
	}

	/** The built-in sitemap would list every author page, and with it every author's username. */
	public static function no_author_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/** WordPress tags comments by signed-in users with "comment-author-<username>". */
	public static function no_username_in_comment_class( $classes ) {
		if ( ! is_array( $classes ) ) {
			return $classes;
		}
		return array_values(
			array_filter(
				$classes,
				static function ( $class ) {
					return 0 !== strpos( (string) $class, 'comment-author-' );
				}
			)
		);
	}

	/**
	 * WordPress guesses a page for an unknown address. For a language-style path like /fr/ or
	 * /en-us/ that guess lands on an unrelated page; a plain "not found" is the honest answer
	 * until that language exists on the site.
	 */
	public static function no_guess_for_language_paths( $do_guess ) {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ) : '';
		$path = trim( (string) wp_parse_url( $uri, PHP_URL_PATH ), '/' );

		// On a site installed in a folder (example.com/blog/), look at the part after the folder.
		$base = trim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );
		if ( '' !== $base && 0 === strpos( $path . '/', $base . '/' ) ) {
			$path = trim( (string) substr( $path, strlen( $base ) ), '/' );
		}

		if ( preg_match( '/^[a-z]{2}(?:[-_][a-z0-9]{2,8})?$/i', $path ) ) {
			return false;
		}
		return $do_guess;
	}
}
