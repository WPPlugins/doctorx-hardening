<?php
/**
 * Down pages kept in step on a network (Feature Map row x.045). Off until switched on.
 *
 * Each site gets a small HTML file, doctorx-hardening-down.html in its own uploads folder, that the web server shows
 * with Retry-After when PHP does not answer or is too slow (502, 503, 504; the server lines are on the screen). While
 * only the database is down, WordPress runs wp-content/db-error.php, which this plugin writes too: it finds the site from
 * the address asked for, without the database, and sends that site's file with 503 and Retry-After. A db-error.php that
 * another plugin or the owner put there is left alone, and the screen says so. PHP is not needed to show the file, so it
 * is written ahead: when the owner saves the wording, when a site's name or language changes and when a new site is made.
 *
 * On a network the wording and look are set once for the whole network (Network Admin > Settings > Down page), and a
 * site may use its own instead (Settings > Hardening > Sign-in and server). On a single site that tab holds them all.
 * The screens show for each site whether its file is current (the same as the page would be written now).
 *
 * Switched off, every site's file is removed again. Nothing here runs on a visitor's page.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Down_Page {

	/** The network's wording and look (a network option; on a single site an ordinary option). */
	const NET = 'doctorx_hardening_down_network';

	/** A site's own choice: on (single site), own wording on a network, and that wording. */
	const SITE = 'doctorx_hardening_down';

	/** The file's name, in each site's uploads folder. */
	const FILE = 'doctorx-hardening-down.html';

	/** The network screen. */
	const SLUG = 'doctorx-hardening-down';

	/** At most this many sites are written and checked in one go. */
	const MAX_SITES = 1000;

	public static function init() {
		add_action( 'update_option_blogname', array( __CLASS__, 'site_changed' ) );
		add_action( 'update_option_WPLANG', array( __CLASS__, 'site_changed' ) );
		add_action( 'add_option_WPLANG', array( __CLASS__, 'site_changed' ) );
		add_action( 'deleted_option', array( __CLASS__, 'option_gone' ) );
		add_action( 'wp_initialize_site', array( __CLASS__, 'new_site' ), 200 );
		// A site moved to another address or removed: the page shown while the database cannot answer follows.
		add_action( 'wp_update_site', array( __CLASS__, 'sites_changed' ) );
		add_action( 'wp_delete_site', array( __CLASS__, 'sites_changed' ) );
		add_action( 'update_option_home', array( __CLASS__, 'sites_changed' ) );
		// The network's own language (Network Admin > Settings): every site that follows it gets its page again.
		add_action( 'update_site_option_WPLANG', array( __CLASS__, 'network_language_changed' ) );
		add_action( 'add_site_option_WPLANG', array( __CLASS__, 'network_language_changed' ) );
		add_action( 'delete_site_option_WPLANG', array( __CLASS__, 'network_language_changed' ) );
		if ( is_admin() ) {
			add_action( 'admin_post_drxh_down_site_save', array( __CLASS__, 'do_site_save' ) );
			add_action( 'admin_post_drxh_down_net_save', array( __CLASS__, 'do_net_save' ) );
			add_action( 'admin_post_drxh_down_write', array( __CLASS__, 'do_write' ) );
			add_action( 'network_admin_menu', array( __CLASS__, 'network_menu' ) );
		}
	}

	/* ------------------------------------------------------------------ settings */

	/** @return array The network's wording and look (on a single site: the site's). */
	public static function net() {
		$v = get_site_option( self::NET, array() );
		$v = is_array( $v ) ? $v : array();
		return array(
			'on'    => ! empty( $v['on'] ) ? 1 : 0,
			'title' => isset( $v['title'] ) ? (string) $v['title'] : '',
			'text'  => isset( $v['text'] ) ? (string) $v['text'] : '',
			'bg'    => isset( $v['bg'] ) ? (string) sanitize_hex_color( (string) $v['bg'] ) : '',
			'fg'    => isset( $v['fg'] ) ? (string) sanitize_hex_color( (string) $v['fg'] ) : '',
		);
	}

	/** @return array This site's own choice (on a network: its own wording, when 'own' is ticked). */
	public static function site() {
		$v = get_option( self::SITE, array() );
		$v = is_array( $v ) ? $v : array();
		return array(
			'own'   => ! empty( $v['own'] ) ? 1 : 0,
			'title' => isset( $v['title'] ) ? (string) $v['title'] : '',
			'text'  => isset( $v['text'] ) ? (string) $v['text'] : '',
			'bg'    => isset( $v['bg'] ) ? (string) sanitize_hex_color( (string) $v['bg'] ) : '',
			'fg'    => isset( $v['fg'] ) ? (string) sanitize_hex_color( (string) $v['fg'] ) : '',
		);
	}

	/** Is the down page switched on (for the network, or for a single site)? */
	public static function on() {
		return (bool) self::net()['on'];
	}

	/**
	 * Clean what a form sent.
	 *
	 * @param array $in Posted values (unslashed).
	 * @return array title, text, bg, fg.
	 */
	public static function clean( array $in ) {
		return array(
			'title' => mb_substr( trim( sanitize_text_field( (string) ( $in['title'] ?? '' ) ) ), 0, 120 ),
			'text'  => mb_substr( trim( sanitize_textarea_field( (string) ( $in['text'] ?? '' ) ) ), 0, 1000 ),
			'bg'    => (string) sanitize_hex_color( (string) ( $in['bg'] ?? '' ) ),
			'fg'    => (string) sanitize_hex_color( (string) ( $in['fg'] ?? '' ) ),
		);
	}

	/* ------------------------------------------------------------------ the page */

	/** @return string The language of the current site (its own setting, else the network's, else English). */
	private static function locale() {
		$loc = (string) get_option( 'WPLANG', '' );
		if ( '' === $loc && is_multisite() ) {
			$loc = (string) get_site_option( 'WPLANG', '' );
		}
		return '' !== $loc ? $loc : 'en_US';
	}

	/**
	 * The page of the current site, as it would be written now.
	 *
	 * @return string
	 */
	public static function page() {
		$net  = self::net();
		$site = is_multisite() ? self::site() : array( 'own' => 0 );
		$pick = static function ( $k ) use ( $net, $site ) {
			return ! empty( $site['own'] ) && '' !== (string) $site[ $k ] ? (string) $site[ $k ] : (string) $net[ $k ];
		};
		$loc      = self::locale();
		$switched = function_exists( 'switch_to_locale' ) && $loc !== determine_locale() && switch_to_locale( $loc );
		$title    = '' !== $pick( 'title' ) ? $pick( 'title' ) : __( 'Back in a few minutes', 'doctorx-hardening' );
		$text     = '' !== $pick( 'text' ) ? $pick( 'text' ) : __( 'This site is taking a short break while something is put right. Please try again in a few minutes. Nothing you sent us is lost.', 'doctorx-hardening' );
		if ( $switched ) {
			restore_previous_locale();
		}
		$bg   = '' !== $pick( 'bg' ) ? $pick( 'bg' ) : '#f6f7f7';
		$fg   = '' !== $pick( 'fg' ) ? $pick( 'fg' ) : '#1d2327';
		$name = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		$body = '';
		foreach ( preg_split( '/\R{2,}/', $text ) as $para ) {
			$body .= '<p>' . nl2br( esc_html( $para ), false ) . '</p>';
		}
		return '<!DOCTYPE html><html lang="' . esc_attr( str_replace( '_', '-', $loc ) ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html( $title . ' - ' . $name ) . '</title></head><body style="font:17px/1.5 system-ui,sans-serif;margin:0;background:' . esc_attr( $bg ) . ';color:' . esc_attr( $fg ) . '"><main style="display:block;max-width:34em;margin:12vh auto;padding:0 16px"><h1 style="font-size:1.6em">' . esc_html( $title ) . '</h1>' . $body . '<p><strong>' . esc_html( $name ) . '</strong></p></main></body></html>' . "\n";
	}

	/** @return string The file of the current site on disk. */
	public static function path() {
		$up = wp_upload_dir( null, false );
		return trailingslashit( (string) $up['basedir'] ) . self::FILE;
	}

	/** @return string The file's address path on the web (/wp-content/uploads/sites/2/doctorx-hardening-down.html). */
	public static function web_path() {
		$up = wp_upload_dir( null, false );
		return trailingslashit( (string) wp_parse_url( (string) $up['baseurl'], PHP_URL_PATH ) ) . self::FILE;
	}

	/** A file system that writes directly (the file is the plugin's own, in the site's uploads folder). */
	private static function fs() {
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Write (or, switched off, remove) the current site's file.
	 *
	 * @return bool The file is as it should be now.
	 */
	public static function write() {
		$path = self::path();
		$fs   = self::fs();
		if ( ! self::on() ) {
			if ( file_exists( $path ) ) {
				wp_delete_file( $path );
			}
			return ! file_exists( $path );
		}
		if ( ! wp_mkdir_p( dirname( $path ) ) ) {
			return false;
		}
		$page = self::page();
		return $fs->put_contents( $path, $page, 0644 ) && $page === $fs->get_contents( $path );
	}

	/**
	 * The current site's file: 'current', 'old' (it differs from the page as it would be written now), 'missing',
	 * or 'off' (switched off and no file left).
	 *
	 * @return string
	 */
	public static function state() {
		$path = self::path();
		if ( ! self::on() ) {
			return file_exists( $path ) ? 'old' : 'off';
		}
		if ( ! file_exists( $path ) ) {
			return 'missing';
		}
		return self::page() === self::fs()->get_contents( $path ) ? 'current' : 'old';
	}

	/** @return int[] The sites to keep (this one on a single site). */
	public static function sites() {
		if ( ! is_multisite() ) {
			return array( get_current_blog_id() );
		}
		return array_map(
			'intval',
			get_sites(
				array(
					'number'   => self::MAX_SITES,
					'fields'   => 'ids',
					'archived' => 0,
					'deleted'  => 0,
				)
			)
		);
	}

	/**
	 * Run something on one site.
	 *
	 * @param int      $id The site.
	 * @param callable $do What to run.
	 * @return mixed
	 */
	private static function on_site( $id, $do ) {
		$switch = is_multisite() && get_current_blog_id() !== (int) $id;
		if ( $switch ) {
			switch_to_blog( (int) $id );
		}
		try {
			return $do();
		} finally {
			if ( $switch ) {
				restore_current_blog();
			}
		}
	}

	/**
	 * Every site's file written again (or removed, when switched off).
	 *
	 * @return array written (int), failed (string[] site names), db (the state of wp-content/db-error.php).
	 */
	public static function write_all() {
		$out = array( 'written' => 0, 'failed' => array(), 'db' => '' );
		foreach ( self::sites() as $id ) {
			$ok = self::on_site( $id, array( __CLASS__, 'write' ) );
			if ( $ok ) {
				++$out['written'];
			} else {
				$out['failed'][] = self::on_site(
					$id,
					static function () {
						return (string) get_option( 'blogname' );
					}
				);
			}
		}
		$out['db'] = self::db_error_write();
		return $out;
	}

	/**
	 * Each site's file, for the check on the screen.
	 *
	 * @return array[] id, name, url, path, web, state.
	 */
	public static function check_all() {
		$out = array();
		foreach ( self::sites() as $id ) {
			$out[] = self::on_site(
				$id,
				static function () use ( $id ) {
					return array(
						'id'    => (int) $id,
						'name'  => (string) get_option( 'blogname' ),
						'url'   => home_url( '/' ),
						'path'  => self::path(),
						'web'   => self::web_path(),
						'state' => self::state(),
					);
				}
			);
		}
		return $out;
	}

	/** A site's name or language changed: its page changes with it. */
	public static function site_changed() {
		if ( self::on() ) {
			self::write();
		}
	}

	/**
	 * The site's own language setting removed (back to the network's or English): its page changes with it.
	 *
	 * @param string $name The option removed.
	 */
	public static function option_gone( $name ) {
		if ( 'WPLANG' === $name ) {
			self::site_changed();
		}
	}

	/** The network's language changed: the files of the sites without a language of their own are written again. */
	public static function network_language_changed() {
		if ( ! is_multisite() || ! self::on() ) {
			return;
		}
		foreach ( self::sites() as $id ) {
			self::on_site(
				$id,
				static function () {
					if ( '' === (string) get_option( 'WPLANG', '' ) ) {
						self::write();
					}
				}
			);
		}
	}

	/**
	 * A new site of the network: its page is written at once.
	 *
	 * @param WP_Site $site The new site.
	 */
	public static function new_site( $site ) {
		if ( $site instanceof WP_Site && self::on() ) {
			self::on_site( (int) $site->blog_id, array( __CLASS__, 'write' ) );
			self::db_error_write();
		}
	}

	/* ------------------------------------------------------------------ the database down */

	/** The first line of the db-error.php this plugin writes: a file without it is somebody else's and is left alone. */
	const DB_MARK = '<?php // DoctorX Hardening down page: written by the plugin, removed when the down page is switched off.';

	/** @return string WordPress's own place for the page it shows while the database cannot answer. */
	public static function db_error_path() {
		return trailingslashit( WP_CONTENT_DIR ) . 'db-error.php';
	}

	/**
	 * Which site's file for which address: host and path (longest first) to the file on disk, and the main site's file.
	 *
	 * @return array map (string[]), main (string).
	 */
	private static function db_error_map() {
		$map  = array();
		$main = '';
		foreach ( self::sites() as $id ) {
			$r = self::on_site(
				$id,
				static function () {
					return array(
						'url'  => home_url( '/' ),
						'path' => self::path(),
					);
				}
			);
			$site = is_multisite() ? get_site( $id ) : null;
			if ( $site ) {
				// On a network WordPress finds the site by its domain and path, so the page is found the same way.
				$r['url'] = 'http://' . $site->domain . $site->path;
			}
			if ( is_main_site( $id ) || ! is_multisite() ) {
				$main = $r['path'];
			}
			$host = strtolower( (string) wp_parse_url( $r['url'], PHP_URL_HOST ) );
			$path = untrailingslashit( (string) wp_parse_url( $r['url'], PHP_URL_PATH ) );
			if ( '' !== $host ) {
				$map[ $host . $path ] = $r['path'];
			}
		}
		uksort(
			$map,
			static function ( $a, $b ) {
				return strlen( $b ) <=> strlen( $a );
			}
		);
		return array(
			'map'  => $map,
			'main' => '' !== $main ? $main : (string) reset( $map ),
		);
	}

	/**
	 * The db-error.php as it would be written now. It runs while the database cannot answer, so it uses plain PHP only:
	 * it finds the site from the address asked for and sends that site's file with 503 and Retry-After.
	 *
	 * @return string
	 */
	public static function db_error_code() {
		$m = self::db_error_map();
		// The addresses and files as JSON text inside a single-quoted string: with every quote and backslash escaped,
		// nothing in them can end the string or run as code.
		$json  = addcslashes( (string) wp_json_encode( $m, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_TAG | JSON_HEX_AMP ), "'\\" );
		$lines = array(
			self::DB_MARK,
			'defined( \'ABSPATH\' ) || exit;',
			'$drxh_all  = json_decode( \'' . $json . '\', true );',
			'$drxh_map  = is_array( $drxh_all ) && isset( $drxh_all[\'map\'] ) && is_array( $drxh_all[\'map\'] ) ? $drxh_all[\'map\'] : array();',
			'$drxh_file = is_array( $drxh_all ) && isset( $drxh_all[\'main\'] ) ? (string) $drxh_all[\'main\'] : \'\';',
			'// WordPress is not loaded here. The host name and the path asked for are cut down to the characters an address can hold',
			'// before they are compared with the list above. They are only compared, never printed, saved or used as a file name.',
			'$drxh_host = isset( $_SERVER[\'HTTP_HOST\'] ) ? (string) preg_replace( \'/[^a-z0-9._\\-\\[\\]:]/\', \'\', strtolower( (string) $_SERVER[\'HTTP_HOST\'] ) ) : \'\';',
			'$drxh_host = (string) preg_replace( \'/:\\d+$/\', \'\', $drxh_host );',
			'$drxh_path = isset( $_SERVER[\'REQUEST_URI\'] ) ? (string) parse_url( (string) preg_replace( \'/[^A-Za-z0-9._~\\/%:?&=+#\\-]/\', \'\', (string) $_SERVER[\'REQUEST_URI\'] ), PHP_URL_PATH ) : \'/\';',
			'$drxh_path = (string) preg_replace( \'/[^A-Za-z0-9._~\\/%\\-]/\', \'\', $drxh_path );',
			'$drxh_at   = $drxh_host . rtrim( (string) $drxh_path, \'/\' ) . \'/\';',
			'foreach ( $drxh_map as $drxh_key => $drxh_one ) {',
			'	if ( 0 === strpos( $drxh_at, $drxh_key . \'/\' ) ) {',
			'		$drxh_file = $drxh_one;',
			'		break;',
			'	}',
			'}',
			'if ( ! headers_sent() ) {',
			'	http_response_code( 503 );',
			'	header( \'Content-Type: text/html; charset=utf-8\' );',
			'	header( \'Retry-After: 120\' );',
			'	header( \'Cache-Control: no-store\' );',
			'}',
			'if ( is_readable( $drxh_file ) ) {',
			'	readfile( $drxh_file );',
			'} else {',
			'	echo \'<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Back in a few minutes</title></head><body><h1>Back in a few minutes</h1><p>Please try again in a few minutes.</p></body></html>\';',
			'}',
		);
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * The db-error.php: 'current', 'old', 'missing', 'other' (somebody else's file, left alone) or 'off'.
	 *
	 * @return string
	 */
	public static function db_error_state() {
		$path = self::db_error_path();
		$has  = file_exists( $path );
		$text = $has ? (string) self::fs()->get_contents( $path ) : '';
		if ( $has && 0 !== strpos( $text, self::DB_MARK ) ) {
			return 'other';
		}
		if ( ! self::on() ) {
			return $has ? 'old' : 'off';
		}
		if ( ! $has ) {
			return 'missing';
		}
		return self::db_error_code() === $text ? 'current' : 'old';
	}

	/**
	 * Write the db-error.php (or, switched off, remove it). Somebody else's db-error.php is not touched.
	 *
	 * @return string The state after: as db_error_state().
	 */
	public static function db_error_write() {
		$path  = self::db_error_path();
		$state = self::db_error_state();
		if ( 'other' === $state || 'off' === $state || 'current' === $state ) {
			return $state;
		}
		if ( ! self::on() ) {
			wp_delete_file( $path );
			return self::db_error_state();
		}
		self::fs()->put_contents( $path, self::db_error_code(), 0644 );
		return self::db_error_state();
	}

	/** A site of the network was moved to another address or removed: the db-error.php follows. */
	public static function sites_changed() {
		if ( self::on() ) {
			self::db_error_write();
		}
	}

	/** @return string What the screen says about the db-error.php ('' when all is well or the page is off). */
	private static function db_error_words( $state ) {
		$w = array(
			'other'   => __( 'Your site already has a db-error.php file that this plugin did not write, in the wp-content folder. It is left as it is, so while the database cannot answer visitors see that file, not this down page. Remove or rename that file, then write the files again.', 'doctorx-hardening' ),
			'old'     => __( 'The page shown while the database cannot answer (wp-content/db-error.php) is not current: write the files again.', 'doctorx-hardening' ),
			'missing' => __( 'The page shown while the database cannot answer (wp-content/db-error.php) could not be written. Check that the wp-content folder can be written to, then write the files again.', 'doctorx-hardening' ),
		);
		return isset( $w[ $state ] ) ? $w[ $state ] : '';
	}

	/**
	 * On a single site: write the db-error.php and say what is wrong with it ('' when nothing is).
	 *
	 * @return string
	 */
	private static function db_error_said() {
		return is_multisite() ? '' : self::db_error_words( self::db_error_write() );
	}

	/** The line under the check table about the db-error.php. */
	private static function db_error_note() {
		$state = self::db_error_state();
		$said  = self::db_error_words( $state );
		if ( '' !== $said ) {
			echo '<p class="notice notice-warning inline" id="drxh-down-dberror" data-state="' . esc_attr( $state ) . '" style="padding:8px 12px;max-width:940px">' . esc_html( $said ) . '</p>';
		} elseif ( 'current' === $state ) {
			echo '<p class="description" id="drxh-down-dberror" data-state="current">' . esc_html__( 'While the database cannot answer, WordPress shows each site\'s down page too (wp-content/db-error.php, current).', 'doctorx-hardening' ) . '</p>';
		}
	}

	/* ------------------------------------------------------------------ server lines */

	/**
	 * The lines for nginx (http block, server block) and for Apache.
	 *
	 * @param array[] $rows check_all().
	 * @return array nginx_http, nginx_server, apache.
	 */
	public static function lines( array $rows ) {
		$http   = array();
		$server = array( '# DoctorX Hardening: the down page, for the server { } block, ABOVE its "location / { }". To undo: remove these lines and run: nginx -t && systemctl reload nginx' );
		$apache = array( '# BEGIN DoctorX Hardening down page (to undo: remove down to END DoctorX Hardening down page)' );
		if ( 1 === count( $rows ) ) {
			$server[] = 'error_page 502 503 504 /doctorx-hardening-down.html;';
			$server[] = 'location = /doctorx-hardening-down.html { internal; alias ' . $rows[0]['path'] . '; add_header Retry-After 120 always; add_header Cache-Control "no-store" always; }';
			$apache   = array_merge( $apache, self::apache_documents( $rows[0]['web'], '' ) );
		} else {
			$http[] = '# DoctorX Hardening: which site\'s down page, for the http { } block. To undo: remove these lines and run: nginx -t && systemctl reload nginx';
			$http[] = 'map "$host$request_uri" $doctorx_down_file {';
			$keyed  = array();
			foreach ( $rows as $r ) {
				$host = (string) wp_parse_url( $r['url'], PHP_URL_HOST );
				$path = (string) wp_parse_url( $r['url'], PHP_URL_PATH );
				$keyed[ $host . ( '' !== $path ? $path : '/' ) ] = $r;
			}
			uksort(
				$keyed,
				static function ( $a, $b ) {
					return strlen( $b ) <=> strlen( $a );
				}
			);
			$main     = '';
			$main_web = '';
			$first    = true;
			foreach ( $keyed as $key => $r ) {
				if ( is_main_site( $r['id'] ) ) {
					$main     = $r['path'];
					$main_web = $r['web'];
				}
				// A site's path matches with or without its last slash (/two, /two/, /two?x), not /twofold.
				$slash  = strpos( $key, '/' );
				$at     = false !== $slash ? substr( $key, $slash ) : '/';
				$http[] = '    "~^' . ( '/' === $at ? preg_quote( $key ) : preg_quote( untrailingslashit( $key ) ) . '(/|\\?|$)' ) . '" ' . $r['path'] . ';';
				$host   = (string) wp_parse_url( $r['url'], PHP_URL_HOST );
				$path   = (string) wp_parse_url( $r['url'], PHP_URL_PATH );
				$test   = "%{HTTP_HOST} == '" . $host . "'" . ( '' !== $path && '/' !== $path ? ' && %{REQUEST_URI} =~ m#^' . preg_quote( untrailingslashit( $path ), '#' ) . '(/|$)#' : '' );
				// One chain (If, ElseIf): Apache applies every matching <If> and the last one wins, so a site's own block
				// must not be followed by the main site's.
				$apache[] = ( $first ? '<If "' : '<ElseIf "' ) . $test . '">';
				$apache   = array_merge( $apache, self::apache_documents( $r['web'], '    ' ) );
				$apache[] = $first ? '</If>' : '</ElseIf>';
				$first    = false;
			}
			$apache[] = '<Else>';
			$apache   = array_merge( $apache, self::apache_documents( '' !== $main_web ? $main_web : $rows[0]['web'], '    ' ) );
			$apache[] = '</Else>';
			$http[]   = '    default ' . ( '' !== $main ? $main : $rows[0]['path'] ) . ';';
			$http[]   = '}';
			$server[] = 'error_page 502 503 504 /doctorx-hardening-down.html;';
			$server[] = 'location = /doctorx-hardening-down.html { internal; alias $doctorx_down_file; add_header Retry-After 120 always; add_header Cache-Control "no-store" always; }';
		}
		$apache[] = '# END DoctorX Hardening down page';
		return array(
			'nginx_http'   => $http ? implode( "\n", $http ) . "\n" : '',
			'nginx_server' => implode( "\n", $server ) . "\n",
			'apache'       => implode( "\n", $apache ) . "\n",
		);
	}

	/**
	 * Apache: the file for the three answers PHP's absence gives (503 when PHP-FPM or the proxied PHP does not answer, 502
	 * for a broken answer, 504 when it is too slow), with Retry-After and no-store as nginx gets them (mod_headers).
	 *
	 * @param string $web    The file's address path.
	 * @param string $indent Spaces before each line.
	 * @return string[]
	 */
	private static function apache_documents( $web, $indent ) {
		$out = array();
		foreach ( array( 502, 503, 504 ) as $code ) {
			$out[] = $indent . 'ErrorDocument ' . $code . ' ' . $web;
		}
		$out[] = $indent . '<IfModule mod_headers.c>';
		// Only when the answer has none of its own (WordPress's maintenance answer sends Retry-After itself): two of them
		// would leave the browser and caches to pick one.
		$out[] = $indent . "    Header always set Retry-After \"120\" \"expr=%{REQUEST_STATUS} in {'502','503','504'} && -z resp('Retry-After')\"";
		$out[] = $indent . "    Header always set Cache-Control \"no-store\" \"expr=%{REQUEST_STATUS} in {'502','503','504'} && -z resp('Cache-Control')\"";
		$out[] = $indent . '</IfModule>';
		return $out;
	}

	/* ------------------------------------------------------------------ handlers */

	/**
	 * A posted value of the form whose nonce was checked (lines kept for the wording).
	 *
	 * @param string $nonce The form's nonce action.
	 * @param string $key   Field name.
	 * @return string
	 */
	private static function post( $nonce, $key ) {
		if ( ! isset( $_POST[ $key ], $_POST['_wpnonce'] ) || is_array( $_POST[ $key ] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), $nonce ) ) {
			return '';
		}
		return sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) );
	}

	/** @return array The wording fields of the form whose nonce was checked. */
	private static function posted( $nonce ) {
		$in = array();
		foreach ( array( 'title', 'text', 'bg', 'fg' ) as $k ) {
			$in[ $k ] = self::post( $nonce, 'drxh_down_' . $k );
		}
		return self::clean( $in );
	}

	/** The site's own part: on a single site everything, on a network its own wording. */
	public static function do_site_save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_down_site_save' );
		$fields = self::posted( 'drxh_down_site_save' );
		$on     = '' !== self::post( 'drxh_down_site_save', 'drxh_down_on' ) ? 1 : 0;
		if ( is_multisite() ) {
			$own = '' !== self::post( 'drxh_down_site_save', 'drxh_down_own' ) ? 1 : 0;
			update_option( self::SITE, array_merge( array( 'own' => $own ), $fields ), false );
		} else {
			update_option( self::NET, array_merge( array( 'on' => $on ), $fields ), false );
		}
		$ok = self::write();
		$db = self::db_error_said();
		self::back_site( $ok ? trim( self::said( self::on() ) . ' ' . $db ) : __( 'Saved, but this site\'s down page file could not be written. Check that the uploads folder can be written to.', 'doctorx-hardening' ), $ok ? ( '' !== $db ? 'warning' : 'success' ) : 'error' );
	}

	/** The network's wording and look, written to every site. */
	public static function do_net_save() {
		if ( ! is_multisite() || ! current_user_can( 'manage_network_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'drxh_down_net_save' );
		$on = '' !== self::post( 'drxh_down_net_save', 'drxh_down_on' ) ? 1 : 0;
		update_site_option( self::NET, array_merge( array( 'on' => $on ), self::posted( 'drxh_down_net_save' ) ) );
		$r = self::write_all();
		self::back_net( self::all_said( $r ), $r['failed'] || '' !== self::db_error_words( $r['db'] ) ? 'warning' : 'success' );
	}

	/** Write every file again (network), or this site's (single site or one site of a network). */
	public static function do_write() {
		check_admin_referer( 'drxh_down_write' );
		$net = is_multisite() && 'network' === self::post( 'drxh_down_write', 'drxh_down_scope' );
		if ( ! current_user_can( $net ? 'manage_network_options' : 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do that.', 'doctorx-hardening' ), '', array( 'response' => 403 ) );
		}
		if ( $net ) {
			$r = self::write_all();
			self::back_net( self::all_said( $r ), $r['failed'] || '' !== self::db_error_words( $r['db'] ) ? 'warning' : 'success' );
		}
		$ok = self::write();
		$db = self::db_error_said();
		self::back_site( $ok ? trim( self::said( self::on() ) . ' ' . $db ) : __( 'This site\'s down page file could not be written. Check that the uploads folder can be written to.', 'doctorx-hardening' ), $ok ? ( '' !== $db ? 'warning' : 'success' ) : 'error' );
	}

	/** @return string What a save says. */
	private static function said( $on ) {
		return $on ? __( 'Saved. The down page file is current.', 'doctorx-hardening' ) : __( 'Saved. The down page is off and its file was removed.', 'doctorx-hardening' );
	}

	/** @param array $r write_all(). */
	private static function all_said( array $r ) {
		/* translators: %d: number of sites */
		$msg = sprintf( _n( 'Saved. %d site\'s down page file is as it should be.', 'Saved. %d sites\' down page files are as they should be.', $r['written'], 'doctorx-hardening' ), $r['written'] );
		if ( $r['failed'] ) {
			/* translators: %s: site names */
			$msg .= ' ' . sprintf( __( 'Not written: %s. Check that their uploads folders can be written to.', 'doctorx-hardening' ), implode( ', ', array_slice( $r['failed'], 0, 20 ) ) );
		}
		$db = self::db_error_words( (string) ( $r['db'] ?? '' ) );
		return '' !== $db ? $msg . ' ' . $db : $msg;
	}

	private static function back_site( $msg, $state = 'success' ) {
		DoctorX_Hardening_Hold::put_for( get_current_user_id(), 'guard_msg', array( 'msg' => (string) $msg, 'state' => (string) $state ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( DoctorX_Hardening_Guard_Admin::url() . '#drx-down' );
		exit;
	}

	private static function back_net( $msg, $state = 'success' ) {
		set_site_transient( 'doctorx_hardening_down_msg_' . get_current_user_id(), array( 'msg' => (string) $msg, 'state' => 'warning' === $state ? 'warning' : 'success' ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( network_admin_url( 'settings.php?page=' . self::SLUG ) );
		exit;
	}

	/* ------------------------------------------------------------------ screens */

	public static function network_menu() {
		add_submenu_page( 'settings.php', __( 'Down page', 'doctorx-hardening' ), __( 'Down page', 'doctorx-hardening' ), 'manage_network_options', self::SLUG, array( __CLASS__, 'network_screen' ) );
	}

	/** The words of a state. */
	private static function state_words( $state ) {
		$w = array(
			'current' => __( 'Current', 'doctorx-hardening' ),
			'old'     => __( 'Not current: write the files again', 'doctorx-hardening' ),
			'missing' => __( 'Missing: write the files again', 'doctorx-hardening' ),
			'off'     => __( 'Off', 'doctorx-hardening' ),
		);
		return isset( $w[ $state ] ) ? $w[ $state ] : $state;
	}

	/**
	 * The wording and look fields.
	 *
	 * @param array  $v    Values.
	 * @param string $hint What an empty field means.
	 */
	private static function fields( array $v, $hint ) {
		echo '<tr><th scope="row"><label for="drxh-down-title">' . esc_html__( 'Heading', 'doctorx-hardening' ) . '</label></th><td><input type="text" class="regular-text" id="drxh-down-title" name="drxh_down_title" maxlength="120" value="' . esc_attr( $v['title'] ) . '" placeholder="' . esc_attr__( 'Back in a few minutes', 'doctorx-hardening' ) . '"></td></tr>';
		echo '<tr><th scope="row"><label for="drxh-down-text">' . esc_html__( 'Text', 'doctorx-hardening' ) . '</label></th><td><textarea class="large-text" rows="4" id="drxh-down-text" name="drxh_down_text" maxlength="1000">' . esc_textarea( $v['text'] ) . '</textarea><p class="description">' . esc_html( $hint ) . '</p></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Colours', 'doctorx-hardening' ) . '</th><td><label for="drxh-down-bg">' . esc_html__( 'Background', 'doctorx-hardening' ) . '</label> <input type="text" class="code" style="width:7.5em" id="drxh-down-bg" name="drxh_down_bg" maxlength="7" pattern="#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?" placeholder="#f6f7f7" value="' . esc_attr( $v['bg'] ) . '"> <label for="drxh-down-fg">' . esc_html__( 'Text colour', 'doctorx-hardening' ) . '</label> <input type="text" class="code" style="width:7.5em" id="drxh-down-fg" name="drxh_down_fg" maxlength="7" pattern="#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?" placeholder="#1d2327" value="' . esc_attr( $v['fg'] ) . '"></td></tr>';
	}

	/**
	 * The check: each site's file, and the server lines.
	 *
	 * @param array[] $rows check_all().
	 */
	private static function check_table( array $rows ) {
		echo '<table class="widefat striped" id="drxh-down-check" style="max-width:960px"><thead><tr><th scope="col">' . esc_html__( 'Site', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'Down page file', 'doctorx-hardening' ) . '</th><th scope="col">' . esc_html__( 'State', 'doctorx-hardening' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			echo '<tr data-state="' . esc_attr( $r['state'] ) . '"><td>' . esc_html( $r['name'] ) . '<br><span class="description">' . esc_html( $r['url'] ) . '</span></td><td><code style="word-break:break-all">' . esc_html( $r['web'] ) . '</code></td><td><strong>' . esc_html( self::state_words( $r['state'] ) ) . '</strong></td></tr>';
		}
		echo '</tbody></table>';
	}

	/** @param array[] $rows check_all(). */
	private static function lines_box( array $rows ) {
		$l = self::lines( $rows );
		echo '<details id="drxh-down-lines"><summary>' . esc_html__( 'The lines for your web server', 'doctorx-hardening' ) . '</summary>';
		echo '<p class="description">' . esc_html__( 'The web server shows the file, with Retry-After, when PHP does not answer or is too slow (502, 503 and 504). While only the database is down, WordPress shows the same page through wp-content/db-error.php, which needs no lines. Nothing here changes the web server: you or your web host put the lines in place once.', 'doctorx-hardening' ) . '</p>';
		if ( '' !== $l['nginx_http'] ) {
			echo '<p><label for="drxh-down-nh">nginx, http { }</label></p><textarea id="drxh-down-nh" class="large-text code" rows="6" readonly>' . esc_textarea( $l['nginx_http'] ) . '</textarea>';
		}
		echo '<p><label for="drxh-down-ns">nginx, server { }</label></p><textarea id="drxh-down-ns" class="large-text code" rows="3" readonly>' . esc_textarea( $l['nginx_server'] ) . '</textarea>';
		echo '<p><label for="drxh-down-ap">Apache (.htaccess)</label></p><textarea id="drxh-down-ap" class="large-text code" rows="4" readonly>' . esc_textarea( $l['apache'] ) . '</textarea></details>';
	}

	/** @param bool $net For every site of the network. */
	private static function write_button( $net = false ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:8px">';
		echo '<input type="hidden" name="action" value="drxh_down_write">';
		if ( $net ) {
			echo '<input type="hidden" name="drxh_down_scope" value="network">';
		}
		wp_nonce_field( 'drxh_down_write' );
		echo '<button class="button" id="drxh-down-write">' . esc_html__( 'Write the files again', 'doctorx-hardening' ) . '</button></form>';
	}

	/** Network Admin > Settings > Down page. */
	public static function network_screen() {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to see this page.', 'doctorx-hardening' ) );
		}
		$v   = self::net();
		$msg = get_site_transient( 'doctorx_hardening_down_msg_' . get_current_user_id() );
		echo '<div class="wrap" id="drxh-down-net"><h1>' . esc_html__( 'Down page', 'doctorx-hardening' ) . '</h1>';
		if ( is_array( $msg ) && '' !== (string) ( $msg['msg'] ?? '' ) ) {
			delete_site_transient( 'doctorx_hardening_down_msg_' . get_current_user_id() );
			// A file that could not be written is said in a warning, not in a green box.
			echo '<div class="notice notice-' . esc_attr( 'warning' === ( $msg['state'] ?? '' ) ? 'warning' : 'success' ) . '" role="status"><p>' . esc_html( (string) $msg['msg'] ) . '</p></div>';
		}
		echo '<p class="description" style="max-width:760px">' . esc_html__( 'The page every site of the network shows while PHP or the database cannot answer. Set the wording and look once here. A site can use its own on its Settings > Hardening > Sign-in and server screen. Each site\'s file is written when you save, when a site\'s name or language changes and when a new site is made.', 'doctorx-hardening' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_down_net_save">';
		wp_nonce_field( 'drxh_down_net_save' );
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Down page', 'doctorx-hardening' ) . '</th><td><label for="drxh-down-on"><input type="checkbox" id="drxh-down-on" name="drxh_down_on" value="1" ' . checked( (bool) $v['on'], true, false ) . '> ' . esc_html__( 'Write a down page file for every site of the network', 'doctorx-hardening' ) . '</label><p class="description">' . esc_html__( 'Unticked: every site\'s file is removed.', 'doctorx-hardening' ) . '</p></td></tr>';
		self::fields( $v, __( 'Empty: "This site is taking a short break while something is put right." in each site\'s own language. A blank line starts a new paragraph.', 'doctorx-hardening' ) );
		echo '</table>';
		submit_button( __( 'Save and write every site\'s file', 'doctorx-hardening' ) );
		echo '</form>';
		$rows = self::check_all();
		echo '<h2>' . esc_html__( 'Each site\'s file', 'doctorx-hardening' ) . '</h2>';
		self::check_table( $rows );
		self::db_error_note();
		self::write_button( true );
		self::lines_box( $rows );
		echo '</div>';
	}

	/** The site's part on Settings > Hardening > Sign-in and server. */
	public static function section() {
		echo '<h2 id="drx-down">' . esc_html__( 'Down page', 'doctorx-hardening' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="drxh_down_site_save">';
		wp_nonce_field( 'drxh_down_site_save' );
		echo '<table class="form-table" role="presentation">';
		if ( is_multisite() ) {
			$v = self::site();
			echo '<tr><th scope="row">' . esc_html__( 'For the network', 'doctorx-hardening' ) . '</th><td><p>' . esc_html( self::on() ? __( 'On: the network\'s wording and look are written to this site\'s file.', 'doctorx-hardening' ) : __( 'Off for the network. A network administrator switches it on in Network Admin > Settings > Down page.', 'doctorx-hardening' ) ) . '</p>';
			echo '<label for="drxh-down-own"><input type="checkbox" id="drxh-down-own" name="drxh_down_own" value="1" ' . checked( (bool) $v['own'], true, false ) . '> ' . esc_html__( 'Use this site\'s own wording and look', 'doctorx-hardening' ) . '</label></td></tr>';
			self::fields( $v, __( 'Empty: the network\'s wording. A blank line starts a new paragraph.', 'doctorx-hardening' ) );
		} else {
			$v = self::net();
			echo '<tr><th scope="row">' . esc_html__( 'Down page', 'doctorx-hardening' ) . '</th><td><label for="drxh-down-on"><input type="checkbox" id="drxh-down-on" name="drxh_down_on" value="1" ' . checked( (bool) $v['on'], true, false ) . '> ' . esc_html__( 'Write a down page file the web server can show while PHP cannot answer', 'doctorx-hardening' ) . '</label><p class="description">' . esc_html__( 'Written when you save and when the site\'s name or language changes. WordPress shows the same page while the database cannot answer. Unticked: the file is removed.', 'doctorx-hardening' ) . '</p></td></tr>';
			self::fields( $v, __( 'Empty: "This site is taking a short break while something is put right." in the site\'s language. A blank line starts a new paragraph.', 'doctorx-hardening' ) );
		}
		echo '</table>';
		submit_button( __( 'Save the down page', 'doctorx-hardening' ), 'secondary' );
		echo '</form>';
		$rows = self::on_site(
			get_current_blog_id(),
			static function () {
				return array(
					array(
						'id'    => get_current_blog_id(),
						'name'  => (string) get_option( 'blogname' ),
						'url'   => home_url( '/' ),
						'path'  => self::path(),
						'web'   => self::web_path(),
						'state' => self::state(),
					),
				);
			}
		);
		self::check_table( $rows );
		if ( ! is_multisite() ) {
			self::db_error_note();
		}
		self::write_button();
		if ( ! is_multisite() ) {
			self::lines_box( $rows );
		}
	}
}
