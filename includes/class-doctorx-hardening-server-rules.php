<?php
/**
 * Server rules for the owner (or the web host) to put in place: nginx lines, Apache lines (.htaccess), the
 * pages they name and a crawler-list refresh script. Nothing here changes the server: WordPress cannot, and
 * should not, edit the web server's own files. The owner copies what he chose, or downloads it.
 *
 * Rules that apply:
 *   - Nothing here ever turns away a search engine or an AI assistant. The flood limit exempts the crawlers
 *     Google and Bing publish as theirs (the refresh script keeps that list), and the server's own addresses.
 *   - Every piece says what it does and how to undo it (remove the lines, reload the web server).
 *   - "Only through Cloudflare" and the flood limit are the two that can lock out a site set up differently,
 *     so they are not ticked unless the owner ticks them.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Server_Rules {

	/** The pieces the owner can choose, with what each does. */
	public static function pieces() {
		return array(
			'webroot'   => array( __( 'Refuse files that should not be fetched', 'doctorx-hardening' ), __( 'readme.html, license.txt, wp-config.php and its copies (.bak, .old, .orig, .save, ~), database dumps (.sql), archives in the site folder, .git, .env, .htaccess and other dot-files (but not /.well-known/), log files.', 'doctorx-hardening' ) ),
			'uploads'   => array( __( 'No PHP in uploads', 'doctorx-hardening' ), __( 'A .php file that somebody manages to upload into wp-content/uploads is not run.', 'doctorx-hardening' ) ),
			'xmlrpc'    => array( __( 'Refuse xmlrpc.php', 'doctorx-hardening' ), __( 'The old remote-publishing door that password sprays use. Leave it unticked if Jetpack or the WordPress mobile app is used with this site.', 'doctorx-hardening' ) ),
			'headers'   => array( __( 'Security headers', 'doctorx-hardening' ), __( 'HSTS, nosniff, a frame refusal, a referrer policy and a permissions policy on every answer, and no X-Powered-By. (nginx: a location that sets a header of its own drops the server\'s. The lines say where to repeat them.)', 'doctorx-hardening' ) ),
			'login'     => array( __( 'Slow down sign-in guessing', 'doctorx-hardening' ), __( 'At most 10 sign-in page requests a minute from one address (a little burst allowed). The server\'s own and trusted addresses are not limited.', 'doctorx-hardening' ) ),
			'flood'     => array( __( 'Flood limit for the whole site (choose with care)', 'doctorx-hardening' ), __( '240 requests a minute from one address with a burst of 120, then a "slow down" page (429). Verified Google and Bing crawlers, the server itself and the trusted addresses are not limited. Needs the crawler list (the refresh script below).', 'doctorx-hardening' ) ),
			'crawlers'  => array( __( 'Verified crawler lane and fake crawlers', 'doctorx-hardening' ), __( 'A list of the addresses Google and Bing publish for their crawlers, refreshed weekly by a script. A request that calls itself Googlebot or Bingbot from any other address gets 403.', 'doctorx-hardening' ) ),
			'bans'      => array( __( 'The probe ban list', 'doctorx-hardening' ), __( 'The addresses the probe ban holds now, as "deny" lines (refresh them from this screen when the list changes).', 'doctorx-hardening' ) ),
			'offline'   => array( __( 'A friendly page when PHP is down', 'doctorx-hardening' ), __( 'When PHP or the database fails (502, 503, 504), visitors see a short "back in a few minutes" page instead of the server\'s bare error. The page is given below.', 'doctorx-hardening' ) ),
			'cf_only'   => array( __( 'Only through Cloudflare (choose with care)', 'doctorx-hardening' ), __( 'The server answers only Cloudflare and itself, so nobody can go around Cloudflare\'s rules by asking the server directly. Only for a site whose every visitor comes through Cloudflare. Needs the Cloudflare address list (the script refreshes it too).', 'doctorx-hardening' ) ),
			'proxy_ssl' => array( __( 'HTTPS behind a proxy (wp-config.php lines)', 'doctorx-hardening' ), __( 'For a site behind Cloudflare or a load balancer that reaches the server over plain HTTP: WordPress then knows the visitor used HTTPS, and no address it prints starts with http://.', 'doctorx-hardening' ) ),
		);
	}

	/** Ticked when nothing was chosen yet: the ones that cannot lock anybody out. */
	public static function default_pieces() {
		return array( 'webroot', 'uploads', 'headers', 'login', 'offline' );
	}

	/** Addresses never limited: the server's own networks and the guard's trusted list. */
	private static function own_addresses() {
		// The trusted list as the guard reads it (::ffff:198.51.100.0/120 as 198.51.100.0/24; an entry that holds nothing left out).
		return array_values( array_unique( array_merge( array( '127.0.0.0/8', '::1' ), DoctorX_Hardening_Guard::trusted_set() ) ) );
	}

	/** The sign-in page's paths (and the hidden door's, when it is on). */
	private static function login_paths() {
		$paths = array( '/wp-login.php' );
		if ( DoctorX_Hardening_Door::active() ) {
			$paths[] = '/' . DoctorX_Hardening_Door::slug() . '/';
		}
		return $paths;
	}

	/**
	 * nginx: lines for the http { } block, lines for the server { } block, files.
	 *
	 * @param string[] $pick Chosen pieces.
	 * @return array http (string), server (string), files (name => text).
	 */
	public static function nginx( array $pick ) {
		$on     = array_flip( $pick );
		$http   = array( '# DoctorX Hardening: lines for the http { } block (for example in /etc/nginx/conf.d/doctorx-hardening.conf).', '# To undo: remove these lines and run: nginx -t && systemctl reload nginx' );
		$server = array( '# DoctorX Hardening: lines for the server { } block of this site, ABOVE its "location / { }".', '# To undo: remove these lines and run: nginx -t && systemctl reload nginx' );
		$files  = array();
		$own    = self::own_addresses();
		if ( isset( $on['crawlers'] ) || isset( $on['flood'] ) ) {
			$http[] = '';
			$http[] = '# Verified crawlers: /etc/nginx/conf.d/doctorx-crawlers.inc is written by doctorx-crawler-ranges.sh (run it once now, then weekly).';
			$http[] = 'geo $doctorx_verified_crawler {';
			$http[] = '    default 0;';
			$http[] = '    include /etc/nginx/conf.d/doctorx-crawlers.inc;';
			$http[] = '}';
			$files['doctorx-crawler-ranges.sh'] = self::crawler_script( isset( $on['cf_only'] ) );
		}
		if ( isset( $on['flood'] ) || isset( $on['login'] ) ) {
			$http[] = '';
			$http[] = 'geo $doctorx_ours {';
			$http[] = '    default 0;';
			foreach ( $own as $a ) {
				$http[] = '    ' . $a . ' 1;';
			}
			$http[] = '}';
			if ( isset( $on['flood'] ) ) {
				$http[] = 'map "$doctorx_ours$doctorx_verified_crawler" $doctorx_flood_key {';
				$http[] = '    default $binary_remote_addr;';
				$http[] = '    "~1" "";';
				$http[] = '}';
				$http[] = 'limit_req_zone $doctorx_flood_key zone=doctorx_flood:20m rate=240r/m;';
			}
			if ( isset( $on['login'] ) ) {
				$http[] = 'map $doctorx_ours $doctorx_login_key {';
				$http[] = '    default $binary_remote_addr;';
				$http[] = '    1 "";';
				$http[] = '}';
				$http[] = 'limit_req_zone $doctorx_login_key zone=doctorx_login:10m rate=10r/m;';
			}
			$http[] = 'limit_req_status 429;';
		}
		if ( isset( $on['webroot'] ) ) {
			$server[] = '';
			$server[] = '# Files that should never be fetched (dot-files except /.well-known/, copies, dumps, logs).';
			$server[] = 'location ~ /\.(?!well-known/) { return 404; }';
			$server[] = 'location ~* ^/(readme\.html|license\.txt|wp-config\.php|wp-config-sample\.php)$ { return 404; }';
			$server[] = 'location ~* \.(bak|old|orig|save|swp|sql|sql\.gz|log)$ { return 404; }';
			$server[] = '# Archives only outside the media library: a .zip or .tar.gz a page offers for download keeps working.';
			$server[] = 'location ~* ^/(?!wp-content/uploads/).*\.(tar|tar\.gz|tgz|zip|7z)$ { return 404; }';
			$server[] = '# Site Watchman\'s private folders (backups, restore points): Apache refuses them by their own .htaccess.';
			$server[] = 'location ~ "^/wp-content/uploads/doctorx-watchman-[a-z]+-[a-z0-9]{20}/" { return 404; }';
			$server[] = 'location ~* ~$ { return 404; }';
			$server[] = 'location ~* ^/wp-content/.*\.(log|txt\.bak)$ { return 404; }';
		}
		if ( isset( $on['uploads'] ) ) {
			$server[] = '';
			$server[] = '# No PHP in uploads.';
			$server[] = 'location ~* ^/wp-content/uploads/.*\.(php|phtml|phar|php\d)$ { return 403; }';
		}
		if ( isset( $on['xmlrpc'] ) ) {
			$server[] = '';
			$server[] = 'location = /xmlrpc.php { return 403; }';
		}
		if ( isset( $on['crawlers'] ) ) {
			$server[] = '';
			$server[] = '# A Google or Bing agent from an address that is not theirs.';
			$server[] = 'set $doctorx_fake "";';
			$server[] = 'if ($http_user_agent ~* "(googlebot|bingbot)") { set $doctorx_fake "a"; }';
			$server[] = 'if ($doctorx_verified_crawler = 0) { set $doctorx_fake "${doctorx_fake}b"; }';
			$server[] = 'if ($doctorx_fake = "ab") { return 403; }';
		}
		if ( isset( $on['login'] ) ) {
			$server[] = '';
			$server[] = '# Sign-in page: at most 10 a minute per address. Copy the PHP lines of your own "location ~ \.php$" block inside.';
			foreach ( self::login_paths() as $p ) {
				$server[] = 'location = ' . $p . ' {';
				$server[] = '    limit_req zone=doctorx_login burst=5 nodelay;';
				$server[] = '    # include fastcgi lines here, exactly as in your "location ~ \.php$" block (or try_files $uri $uri/ /index.php?$args; for the door).';
				$server[] = '}';
			}
		}
		if ( isset( $on['flood'] ) ) {
			$server[] = '';
			$server[] = '# Flood limit (inside "location / { }" and "location ~ \.php$ { }"):';
			$server[] = '#     limit_req zone=doctorx_flood burst=120 nodelay;';
			$server[] = 'error_page 429 /doctorx-slow-down.html;';
			$server[] = 'location = /doctorx-slow-down.html { internal; root /var/www/doctorx-pages; }';
			$files['doctorx-slow-down.html'] = self::page( __( 'One moment, please', 'doctorx-hardening' ), __( 'Your browser asked this site for a great many pages in a short time. Please wait a minute and try again.', 'doctorx-hardening' ) );
		}
		if ( isset( $on['headers'] ) ) {
			$server[] = '';
			$server[] = '# Security headers. Any location that adds a header of its own must repeat these lines (nginx does not merge them).';
			foreach ( self::headers() as $name => $value ) {
				$server[] = 'add_header ' . $name . ' "' . $value . '" always;';
			}
			$server[] = 'fastcgi_hide_header X-Powered-By;';
			$server[] = 'proxy_hide_header X-Powered-By;';
		}
		if ( isset( $on['bans'] ) ) {
			$server[] = '';
			$server[] = '# The probe ban list as it is now (' . wp_date( 'Y-m-d H:i' ) . ').';
			$bans = DoctorX_Hardening_Probe_Ban::current();
			if ( ! $bans ) {
				$server[] = '# (empty)';
			}
			foreach ( array_keys( $bans ) as $ip ) {
				$server[] = 'deny ' . $ip . ';';
			}
		}
		if ( isset( $on['offline'] ) ) {
			$server[] = '';
			$server[] = '# When PHP or the database is down: a friendly page (save the file below in /var/www/doctorx-pages/).';
			$server[] = 'error_page 502 503 504 /doctorx-offline.html;';
			$server[] = 'location = /doctorx-offline.html { internal; root /var/www/doctorx-pages; add_header Retry-After 120 always; add_header Cache-Control "no-store" always; }';
			$files['doctorx-offline.html'] = self::offline_page();
		}
		if ( isset( $on['cf_only'] ) ) {
			$server[] = '';
			$server[] = '# Only through Cloudflare: /etc/nginx/conf.d/doctorx-cloudflare-allow.inc is written by the same script.';
			$server[] = 'include /etc/nginx/conf.d/doctorx-cloudflare-allow.inc;';
			foreach ( $own as $a ) {
				$server[] = 'allow ' . $a . ';';
			}
			$server[] = 'deny all;';
			if ( ! isset( $files['doctorx-crawler-ranges.sh'] ) ) {
				$files['doctorx-crawler-ranges.sh'] = self::crawler_script( true );
			}
		}
		return array( 'http' => implode( "\n", $http ) . "\n", 'server' => implode( "\n", $server ) . "\n", 'files' => $files );
	}

	/**
	 * Apache: lines for the site's .htaccess (above WordPress's own block).
	 *
	 * @param string[] $pick Chosen pieces.
	 * @return array htaccess (string), uploads (string: wp-content/uploads/.htaccess), files.
	 */
	public static function apache( array $pick ) {
		$on    = array_flip( $pick );
		$lines = array( '# BEGIN DoctorX Hardening (to undo: remove down to END DoctorX Hardening)' );
		$files = array();
		if ( isset( $on['webroot'] ) ) {
			$lines[] = '<FilesMatch "^(readme\.html|license\.txt|wp-config\.php|wp-config-sample\.php)$">';
			$lines[] = '    Require all denied';
			$lines[] = '</FilesMatch>';
			$lines[] = '<FilesMatch "\.(bak|old|orig|save|swp|sql|log)$|\.sql\.gz$|~$">';
			$lines[] = '    Require all denied';
			$lines[] = '</FilesMatch>';
			$lines[] = '# Archives only outside the media library: a .zip or .tar.gz a page offers for download keeps working.';
			$lines[] = 'RedirectMatch 404 ^/(?!wp-content/uploads/).*\.(tar|tar\.gz|tgz|zip|7z)$';
			$lines[] = 'RedirectMatch 404 /\.(?!well-known/)';
		}
		if ( isset( $on['xmlrpc'] ) ) {
			$lines[] = '<Files "xmlrpc.php">';
			$lines[] = '    Require all denied';
			$lines[] = '</Files>';
		}
		if ( isset( $on['headers'] ) ) {
			$lines[] = '<IfModule mod_headers.c>';
			foreach ( self::headers() as $name => $value ) {
				$lines[] = '    Header always set ' . $name . ' "' . $value . '"';
			}
			$lines[] = '    Header always unset X-Powered-By';
			$lines[] = '</IfModule>';
		}
		if ( isset( $on['bans'] ) ) {
			$bans = DoctorX_Hardening_Probe_Ban::current();
			if ( $bans ) {
				$lines[] = '<RequireAll>';
				$lines[] = '    Require all granted';
				foreach ( array_keys( $bans ) as $ip ) {
					$lines[] = '    Require not ip ' . $ip;
				}
				$lines[] = '</RequireAll>';
			}
		}
		if ( isset( $on['offline'] ) ) {
			$lines[] = 'ErrorDocument 503 /doctorx-offline.html';
			$files['doctorx-offline.html'] = self::offline_page();
		}
		$lines[] = '# END DoctorX Hardening';
		$uploads = isset( $on['uploads'] ) ? "# DoctorX Hardening: no PHP in uploads (save as wp-content/uploads/.htaccess).\n<FilesMatch \"\\.(php|phtml|phar|php\\d)$\">\n    Require all denied\n</FilesMatch>\n" : '';
		if ( isset( $on['login'] ) || isset( $on['flood'] ) || isset( $on['crawlers'] ) || isset( $on['cf_only'] ) ) {
			$lines[] = '# (The sign-in limit, the flood limit, the crawler lane and "only through Cloudflare" need nginx or the host\'s firewall: Apache has no built-in equivalent. The sign-in guard and the probe ban of this plugin do the same work inside WordPress.)';
		}
		return array( 'htaccess' => implode( "\n", $lines ) . "\n", 'uploads' => $uploads, 'files' => $files );
	}

	/**
	 * Lines that close one private folder to the web (for the daily self-check, when a probe file there was fetched).
	 * The folder's own .htaccess does this on Apache with overrides allowed; nginx never reads it.
	 *
	 * @param string $dir  The folder on disk.
	 * @param string $path Its web path (/wp-content/uploads/...).
	 * @return array nginx (string), apache (string).
	 */
	public static function private_folder( $dir, $path ) {
		$path = '/' . trim( (string) $path, '/' ) . '/';
		return array(
			'nginx'  => 'location ^~ ' . $path . ' { deny all; return 404; }',
			'apache' => '<Directory "' . untrailingslashit( (string) $dir ) . "\">\n    Require all denied\n</Directory>",
		);
	}

	/** wp-config.php lines for a site behind a TLS-ending proxy. */
	public static function wp_config_lines() {
		return "// DoctorX Hardening: HTTPS behind a proxy (put above \"That's all, stop editing\"; remove to undo).\nif ( isset( \$_SERVER['HTTP_X_FORWARDED_PROTO'] ) && 'https' === strtolower( \$_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) {\n\t\$_SERVER['HTTPS'] = 'on';\n}\n";
	}

	/** The headers every page gets. */
	public static function headers() {
		return array(
			'Strict-Transport-Security' => 'max-age=31536000',
			'X-Content-Type-Options'    => 'nosniff',
			'X-Frame-Options'           => 'SAMEORIGIN',
			'Referrer-Policy'           => 'strict-origin-when-cross-origin',
			'Permissions-Policy'        => 'camera=(), microphone=(), geolocation=(), payment=()',
		);
	}

	/** A small page in the site's name. */
	private static function page( $title, $text ) {
		$name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		return '<!DOCTYPE html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html( $title . ' - ' . $name ) . '</title></head><body style="font:17px/1.5 system-ui,sans-serif;margin:0;background:#f6f7f7;color:#1d2327"><main style="display:block;max-width:34em;margin:12vh auto;padding:0 16px"><h1 style="font-size:1.6em">' . esc_html( $title ) . '</h1><p>' . esc_html( $text ) . '</p><p><strong>' . esc_html( $name ) . '</strong></p></main></body></html>' . "\n";
	}

	public static function offline_page() {
		return self::page( __( 'Back in a few minutes', 'doctorx-hardening' ), __( 'This site is taking a short break while something is put right. Please try again in a few minutes. Nothing you sent us is lost.', 'doctorx-hardening' ) );
	}

	/**
	 * The script that keeps the crawler list (and the Cloudflare list) current. Uses curl and PHP, which every
	 * WordPress server has.
	 *
	 * @param bool $cloudflare Also write the Cloudflare allow list.
	 * @return string
	 */
	public static function crawler_script( $cloudflare = false ) {
		$sh  = "#!/bin/sh\n# DoctorX Hardening: refresh the verified crawler addresses for nginx (run once now, then weekly from cron, as root).\n";
		$sh .= "# Writes /etc/nginx/conf.d/doctorx-crawlers.inc" . ( $cloudflare ? ' and doctorx-cloudflare-allow.inc' : '' ) . ", tests nginx, reloads it; keeps the old file when a download fails.\nset -u\nD=/etc/nginx/conf.d\nT=\$(mktemp -d)\n";
		$sh .= "ok=1\nfor u in https://developers.google.com/static/search/apis/ipranges/googlebot.json https://developers.google.com/static/search/apis/ipranges/special-crawlers.json https://www.bing.com/toolbox/bingbot.json; do\n  curl -fsSL --max-time 30 \"\$u\" >> \"\$T/all.json.list\" && echo >> \"\$T/all.json.list\" || ok=0\ndone\n";
		$sh .= "[ \"\$ok\" = 1 ] || { echo 'a crawler list could not be downloaded: the old file stays'; rm -rf \"\$T\"; exit 1; }\n";
		$sh .= "php -r '\$n=0; foreach (file(\$argv[1]) as \$l) { \$j=json_decode(\$l,true); foreach ((array)(\$j[\"prefixes\"]??[]) as \$p) { foreach ([\"ipv4Prefix\",\"ipv6Prefix\"] as \$k) { if (!empty(\$p[\$k])) { echo \$p[\$k], \" 1;\\n\"; \$n++; } } } } if (\$n < 10) { fwrite(STDERR, \"too few ranges\\n\"); exit(1); }' \"\$T/all.json.list\" > \"\$T/doctorx-crawlers.inc\" || { rm -rf \"\$T\"; exit 1; }\n";
		if ( $cloudflare ) {
			$sh .= "{ curl -fsS --max-time 30 https://www.cloudflare.com/ips-v4; echo; curl -fsS --max-time 30 https://www.cloudflare.com/ips-v6; } | grep -E '^[0-9a-f:.]+/[0-9]+\$' | sed 's/^/allow /; s/\$/;/' > \"\$T/doctorx-cloudflare-allow.inc\"\n"; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- text of a script the owner runs on the server: nothing is loaded into a page.
			$sh .= "[ \$(wc -l < \"\$T/doctorx-cloudflare-allow.inc\") -ge 10 ] || { echo 'the Cloudflare list looks wrong: the old file stays'; rm -rf \"\$T\"; exit 1; }\n";
		}
		$sh .= "for f in \"\$T\"/*.inc; do b=\$(basename \"\$f\"); [ -f \"\$D/\$b\" ] && cp \"\$D/\$b\" \"\$D/\$b.prev\"; cp \"\$f\" \"\$D/\$b\"; done\n";
		$sh .= "if nginx -t 2>/dev/null; then systemctl reload nginx || nginx -s reload; else for f in \"\$T\"/*.inc; do b=\$(basename \"\$f\"); [ -f \"\$D/\$b.prev\" ] && cp \"\$D/\$b.prev\" \"\$D/\$b\"; done; echo 'nginx did not accept the new lists: the old ones are back'; fi\nrm -rf \"\$T\"\n";
		return $sh;
	}
}
