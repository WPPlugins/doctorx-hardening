<?php
/**
 * Server rules for the owner (or the web host) to put in place: nginx lines, Apache lines (.htaccess), the
 * pages they name and a crawler-list refresh script. Nothing here changes the server: WordPress cannot, and
 * should not, edit the web server's own files. The owner copies what he chose, or downloads it.
 *
 * Rules that apply:
 *   - Nothing here turns away a search engine or an AI answer engine (an assistant that fetches a page to answer
 *     a question). The flood limit exempts the crawlers the engines publish as theirs (the refresh script keeps
 *     that list), and the server's own addresses. Answer engines get a share of that lane, not all of it.
 *   - The one piece that refuses crawlers ("ai_training") names AI training crawlers and bulk scrapers only. It is
 *     not ticked unless the owner ticks it (it also refuses SEO tools an owner may use on the site).
 *   - Every piece says what it does and how to undo it (remove the lines, reload the web server).
 *   - "Only through Cloudflare" and the flood limit are the two that can lock out a site set up differently,
 *     so they are not ticked unless the owner ticks them.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Server_Rules {

	/**
	 * AI training crawlers and bulk scrapers: refused at the door. The answer engines (OAI-SearchBot, ChatGPT-User,
	 * PerplexityBot, Perplexity-User, Claude-SearchBot, Claude-User) are not in it, and none of these names is a
	 * part of theirs.
	 */
	const TRAINING_BOTS = 'Bytespider|TikTokSpider|DotBot|MJ12bot|SemrushBot|AhrefsBot|GPTBot|Amazonbot|ClaudeBot|anthropic-ai|Applebot-Extended|CCBot|DataForSeoBot|ImageSiftBot|FacebookBot|meta-externalagent|img2dataset|Diffbot|magpie-crawler';

	/** Requests a minute for each AI or bulk crawler family. */
	const FAMILY_RATE = 30;

	/**
	 * Each AI or bulk crawler family has one bucket, whatever address it comes from. A person's own live question
	 * first. Review 1: the search and answer crawlers of a company (OAI-SearchBot, Claude-SearchBot,
	 * meta-externalfetcher) have a bucket apart from its training crawler, and the search engines Petal Search
	 * and You.com are not counted with SEO tools or scrapers, so a training crawl or a tool never uses up the
	 * minute of an answer engine. Googlebot, Bingbot, Applebot, DuckDuckBot and the other search engines are in
	 * no bucket.
	 */
	private static function families() {
		return array(
			'perplexity-user'                                             => 'perplexity_user',
			'chatgpt-user'                                                => 'openai_user',
			'claude-user'                                                 => 'anthropic_user',
			'meta-externalfetcher'                                        => 'meta_user',
			'oai-searchbot'                                               => 'openai_search',
			'claude-searchbot'                                            => 'anthropic_search',
			'perplexity'                                                  => 'perplexity',
			'petalbot'                                                    => 'petal',
			'youbot'                                                      => 'you',
			'gptbot'                                                      => 'openai',
			'(claudebot|anthropic-ai)'                                    => 'anthropic',
			'ccbot'                                                       => 'commoncrawl',
			'bytespider'                                                  => 'bytedance',
			'amazonbot'                                                   => 'amazon',
			'(meta-externalagent|facebookbot)'                            => 'meta',
			'(semrushbot|ahrefsbot|mj12bot|dotbot|dataforseobot|barkrowler|blexbot)' => 'seotools',
			'(diffbot|timpibot|imagesiftbot|cohere-ai|ai2bot)'            => 'otherai',
		);
	}

	/** The pieces the owner can choose, with what each does. */
	public static function pieces() {
		return array(
			'webroot'   => array( __( 'Refuse files that should not be fetched', 'doctorx-hardening' ), __( 'readme.html and its renamed copies (readme-1a2b3c.html), license.txt, the .txt files of wp-includes, wp-config.php and every file whose name starts with wp-config, copies of PHP files (x.php.old, x.php-backup, x.php_), backups and dumps (.bak, .old, .orig, .save, .swp, .swo, .sql, also with more after them such as .bak-2026), archives in the site folder, .git, .env, .htaccess and other dot-files (but not /.well-known/), log files, and any .php file under wp-content asked for by its own address (WordPress loads those itself: a plugin that asks visitors to open one of its .php files directly, which is rare, would stop working).', 'doctorx-hardening' ) ),
			'uploads'   => array( __( 'No PHP in uploads', 'doctorx-hardening' ), __( 'A .php file that somebody manages to upload into wp-content/uploads is not run.', 'doctorx-hardening' ) ),
			'xmlrpc'    => array( __( 'Refuse xmlrpc.php', 'doctorx-hardening' ), __( 'The old remote-publishing door that password sprays use. Leave it unticked if Jetpack or the WordPress mobile app is used with this site.', 'doctorx-hardening' ) ),
			'headers'   => array( __( 'Security headers', 'doctorx-hardening' ), __( 'HSTS, nosniff, a frame refusal, a referrer policy and a permissions policy on every answer (a page that sends its own permissions policy, for example one that uses the microphone, keeps it, so the browser never gets two), and no X-Powered-By. (nginx: a location that sets a header of its own drops the server\'s. The lines say where to repeat them.)', 'doctorx-hardening' ) ),
			'login'     => array( __( 'Slow down sign-in guessing', 'doctorx-hardening' ), __( 'At most 10 sign-in page requests a minute from one address (a little burst allowed). The server\'s own and trusted addresses are not limited.', 'doctorx-hardening' ) ),
			'lanes'     => array( __( 'A ceiling for each lane of traffic (choose with care)', 'doctorx-hardening' ), __( 'How many requests may be open at the same moment, for the whole site, in each lane: visitors who are not signed in, signed-in people, callbacks that a plugin names through the doctorx_hardening_hook_paths filter (none unless one does), verified search crawlers, and answer engines inside the crawler lane. A flood from thousands of addresses then fills only its own lane, and what goes over its ceiling gets the "slow down" page (429) at no cost to PHP. The numbers suit a server with about 80 PHP workers: the lines say how to scale them. The server itself and the trusted addresses are not counted.', 'doctorx-hardening' ) ),
			'flood'     => array( __( 'Flood limit for the whole site (choose with care)', 'doctorx-hardening' ), __( '240 requests a minute from one address with a burst of 120, then a "slow down" page (429). Verified search and answer-engine crawlers (the addresses Google, Bing, Apple, DuckDuckGo, OpenAI and Perplexity publish), the server itself and the trusted addresses are not limited. Needs the crawler list (the refresh script below).', 'doctorx-hardening' ) ),
			'crawlers'  => array( __( 'Verified crawler lane and fake crawlers', 'doctorx-hardening' ), __( 'A list of the addresses Google, Bing, Apple, DuckDuckGo, OpenAI and Perplexity publish for their crawlers, refreshed weekly by a script. A request that calls itself Googlebot or Bingbot from any other address gets 403. Each AI or bulk crawler family (OpenAI, Anthropic, Perplexity, Common Crawl, the SEO tools and others) gets 30 requests a minute that reach PHP, whatever address it comes from (then 429, which crawlers obey). A live question that a person asks an assistant, and the search crawler of an answer engine, each have a bucket of their own, apart from the training crawlers. Googlebot, Bingbot and the other search engines are in no bucket.', 'doctorx-hardening' ) ),
			'ai_training' => array( __( 'Refuse AI training crawlers', 'doctorx-hardening' ), __( 'Crawlers that collect pages to train AI models (GPTBot, ClaudeBot, CCBot, Bytespider, meta-externalagent and others) and bulk scrapers get no answer at all (nginx 444, Apache 403), even when they ignore robots.txt. AI answer engines (ChatGPT search, Perplexity, Claude search) and search engines are let in. The list also holds SEO tool crawlers (SemrushBot, AhrefsBot and others): leave it unticked if you check this site with one of them.', 'doctorx-hardening' ) ),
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
		if ( isset( $on['crawlers'] ) || isset( $on['flood'] ) || isset( $on['lanes'] ) ) {
			$http[] = '';
			$http[] = '# Verified crawlers: /etc/nginx/conf.d/doctorx-crawlers.inc is written by doctorx-crawler-ranges.sh (run it once now, then weekly).';
			$http[] = 'geo $doctorx_verified_crawler {';
			$http[] = '    default 0;';
			$http[] = '    include /etc/nginx/conf.d/doctorx-crawlers.inc;';
			$http[] = '}';
			$files['doctorx-crawler-ranges.sh'] = self::crawler_script( isset( $on['cf_only'] ) );
		}
		if ( isset( $on['crawlers'] ) ) {
			$http[] = '';
			$http[] = '# Each AI or bulk crawler family: one bucket of ' . self::FAMILY_RATE . ' requests a minute, whatever address it comes from. The server itself is not counted.';
			$http[] = 'map $http_user_agent $doctorx_aibot_family {';
			$http[] = '    default "";';
			foreach ( self::families() as $re => $family ) {
				$http[] = '    ~*' . $re . ' ' . $family . ';';
			}
			$http[] = '}';
			$http[] = 'map $doctorx_ours $doctorx_aibot_key {';
			$http[] = '    default $doctorx_aibot_family;';
			$http[] = '    1 "";';
			$http[] = '}';
			$http[] = 'limit_req_zone $doctorx_aibot_key zone=doctorx_aibot:1m rate=' . self::FAMILY_RATE . 'r/m;';
		}
		if ( isset( $on['flood'] ) || isset( $on['login'] ) || isset( $on['lanes'] ) || isset( $on['crawlers'] ) ) {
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
			if ( isset( $on['lanes'] ) ) {
				$http = array_merge( $http, self::lane_http() );
			}
			$http[] = 'limit_req_status 429;';
		}
		if ( isset( $on['headers'] ) ) {
			$headers = self::headers();
			$http[]  = '';
			$http[]  = '# A page that sends its own permissions policy keeps it (for example to use the microphone), so the browser gets one. Every other answer gets ours.';
			$http[]  = 'map $upstream_http_permissions_policy $doctorx_permissions_policy {';
			$http[]  = '    default "";';
			$http[]  = '    "" "' . $headers[ self::PAGE_OWN ] . '";';
			$http[]  = '}';
		}
		if ( isset( $on['ai_training'] ) ) {
			$http[] = '';
			$http[] = '# AI training crawlers and bulk scrapers: no answer at all (444). The answer engines are not in the list.';
			$http[] = 'map $http_user_agent $doctorx_block_bot {';
			$http[] = '    default 0;';
			$http[] = '    "~*(' . self::TRAINING_BOTS . ')" 1;';
			$http[] = '}';
		}
		if ( isset( $on['webroot'] ) ) {
			$server[] = '';
			$server[] = '# Files that should never be fetched (dot-files except /.well-known/, copies, dumps, logs).';
			$server[] = 'location ~ /\.(?!well-known/) { return 404; }';
			$server[] = 'location ~* ^/(readme[^/]*\.html|license\.txt|wp-includes/.*\.txt)$ { return 404; }';
			$server[] = '# Every file named wp-config..., a backup or dump with anything after its ending (.bak-2026), and a copy of a PHP file (x.php.old, x.php-backup, x.php_).';
			$server[] = 'location ~* "(?:/wp-config[^/]*|\.(?:bak|orig|save|swp|swo|sql)(?:[.\-_][^/]*)?|\.php[.\-_~][^/]*|~)$" { return 404; }';
			$server[] = 'location ~* \.(bak|old|orig|save|swp|sql|sql\.gz|log)$ { return 404; }';
			$server[] = '# Archives only outside the media library: a .zip or .tar.gz a page offers for download keeps working.';
			$server[] = 'location ~* ^/(?!wp-content/uploads/).*\.(tar|tar\.gz|tgz|zip|7z)$ { return 404; }';
			$server[] = '# Site Watchman\'s private folders (backups, restore points): Apache refuses them by their own .htaccess.';
			$server[] = 'location ~ "^/wp-content/uploads/doctorx-watchman-[a-z]+-[a-z0-9]{20}/" { return 404; }';
			$server[] = 'location ~* ~$ { return 404; }';
			$server[] = 'location ~* ^/wp-content/.*\.(log|txt\.bak)$ { return 404; }';
			$server[] = '# No .php file under wp-content is asked for by its own address: WordPress loads them itself. 404 says nothing about what is there.';
			$server[] = 'location ~* ^/wp-content/.*\.php$ { return 404; }';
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
			$server[] = '';
			$server[] = '';
			$server[] = '# Each AI or bulk crawler family: ' . self::FAMILY_RATE . ' requests a minute (then 429). Only requests that reach PHP are counted: put this line inside "location ~ \\.php$ { }" and inside any location of your own that passes requests to PHP.';
			$server[] = '#     limit_req zone=doctorx_aibot burst=10 nodelay;';
			$server[] = '# The answer engines\' own share of the crawler lane is in the piece "A ceiling for each lane of traffic".';
		}
		if ( isset( $on['ai_training'] ) ) {
			$server[] = '';
			$server[] = '# AI training crawlers and bulk scrapers: the connection is closed without an answer.';
			$server[] = 'if ($doctorx_block_bot) { return 444; }';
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
		if ( isset( $on['lanes'] ) ) {
			$server[] = '';
			$server[] = '# A ceiling for each lane of traffic (requests open at the same moment, for the whole site). Lanes with no key are not counted.';
			$server[] = '# The numbers suit about 80 PHP workers. For another number of workers keep the same shares: visitors 60%, signed-in 30%, callbacks 15%, crawlers 40%, answer engines 15%.';
			$server[] = '# Only requests that reach PHP are counted: put these lines inside "location ~ \\.php$ { }" and inside any location of your own that passes requests to PHP (such as one for /wp-admin/admin-ajax.php). Never in the server block itself: there every image, script and style would count too.';
			foreach ( self::lane_ceilings() as $zone => $n ) {
				$server[] = '#     limit_conn ' . $zone . ' ' . (int) $n . ';';
			}
			$server[] = '#     limit_conn_status 429;';
		}
		if ( isset( $on['flood'] ) ) {
			$server[] = '';
			$server[] = '# Flood limit (inside "location / { }" and "location ~ \.php$ { }"):';
			$server[] = '#     limit_req zone=doctorx_flood burst=120 nodelay;';
		}
		if ( isset( $on['flood'] ) || isset( $on['lanes'] ) ) {
			$server[] = 'error_page 429 /doctorx-slow-down.html;';
			$server[] = 'location = /doctorx-slow-down.html { internal; root /var/www/doctorx-pages; add_header Retry-After 60 always; add_header Cache-Control "no-store" always; }';
			$files['doctorx-slow-down.html'] = self::page( __( 'One moment, please', 'doctorx-hardening' ), __( 'Your browser asked this site for a great many pages in a short time. Please wait a minute and try again.', 'doctorx-hardening' ) );
		}
		if ( isset( $on['headers'] ) ) {
			$server[] = '';
			$server[] = '# Security headers. Any location that adds a header of its own must repeat these lines (nginx does not merge them).';
			$server[] = '# $doctorx_permissions_policy comes from the map in the http lines: paste both parts together, or nginx will not start.';
			foreach ( self::headers() as $name => $value ) {
				if ( self::PAGE_OWN === $name ) {
					// The map in the http lines: empty when the page sent its own, and nginx adds no header for an empty value.
					$server[] = 'add_header ' . $name . ' $doctorx_permissions_policy always;';
					continue;
				}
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
			$lines[] = '<FilesMatch "^(readme[^/]*\.html|license\.txt|wp-config[^/]*)$">';
			$lines[] = '    Require all denied';
			$lines[] = '</FilesMatch>';
			$lines[] = '<FilesMatch "\.(bak|old|orig|save|swp|sql|log)$|\.sql\.gz$|~$|\.(bak|orig|save|swp|swo|sql)[.\-_][^/]*$|\.php[.\-_~][^/]*$">';
			$lines[] = '    Require all denied';
			$lines[] = '</FilesMatch>';
			$lines[] = 'RedirectMatch 404 (?i)^/wp-includes/.*\.txt$';
			$lines[] = 'RedirectMatch 404 (?i)^/wp-content/.*\.php$';
			$lines[] = '# Archives only outside the media library: a .zip or .tar.gz a page offers for download keeps working.';
			$lines[] = 'RedirectMatch 404 ^/(?!wp-content/uploads/).*\.(tar|tar\.gz|tgz|zip|7z)$';
			$lines[] = 'RedirectMatch 404 /\.(?!well-known/)';
		}
		if ( isset( $on['ai_training'] ) ) {
			$lines[] = '# AI training crawlers and bulk scrapers: 403 (Apache has no 444). The answer engines are not in the list.';
			$lines[] = '<IfModule mod_rewrite.c>';
			$lines[] = '    RewriteEngine On';
			$lines[] = '    RewriteCond %{HTTP_USER_AGENT} (' . self::TRAINING_BOTS . ') [NC]';
			$lines[] = '    RewriteRule ^ - [F]';
			$lines[] = '</IfModule>';
		}
		if ( isset( $on['xmlrpc'] ) ) {
			$lines[] = '<Files "xmlrpc.php">';
			$lines[] = '    Require all denied';
			$lines[] = '</Files>';
		}
		if ( isset( $on['headers'] ) ) {
			$lines[] = '<IfModule mod_headers.c>';
			$lines[] = '    # The Permissions-Policy line needs Apache 2.4.10 or later (it checks the page did not send its own).';
			foreach ( self::headers() as $name => $value ) {
				// A page that sends its own permissions policy keeps it (for example to use the microphone): one header.
				$lines[] = '    Header always set ' . $name . ' "' . $value . '"' . ( self::PAGE_OWN === $name ? ' "expr=-z resp(\'' . $name . '\')"' : '' );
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
		if ( isset( $on['login'] ) || isset( $on['flood'] ) || isset( $on['crawlers'] ) || isset( $on['cf_only'] ) || isset( $on['lanes'] ) ) {
			$lines[] = '# (The sign-in limit, the flood limit, the lane ceilings, the crawler lane and "only through Cloudflare" need nginx or the host\'s firewall: Apache has no built-in equivalent. The sign-in guard and the probe ban of this plugin do the same work inside WordPress.)';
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

	/**
	 * The callbacks that get a lane of their own (services that call the site back without a cookie): a flood in the
	 * visitors' lane then cannot make them fail. None by default: a plugin with such a REST route names it through the
	 * filter below. Each path is given in its two forms, /wp-json/... and ?rest_route=...
	 *
	 * @return string[] REST paths after /wp-json/ (lower case, no leading slash).
	 */
	public static function hook_paths() {
		/**
		 * The REST paths of the callback lane.
		 *
		 * @param string[] $paths Paths after /wp-json/, such as 'example/v1/callback'.
		 */
		$paths = (array) apply_filters( 'doctorx_hardening_hook_paths', array() );
		return array_values( array_filter( array_map( 'strtolower', array_map( 'strval', $paths ) ), static function ( $p ) {
			return (bool) preg_match( '#^[a-z0-9][a-z0-9/_-]*$#', $p );
		} ) );
	}

	/**
	 * The lane ceilings, zone => requests open at the same moment (the shares of a server with about 80 PHP workers).
	 *
	 * @return int[]
	 */
	public static function lane_ceilings() {
		$want = array(
			'doctorx_lane_visitors' => 48,
			'doctorx_lane_members'  => 24,
			'doctorx_lane_hooks'    => 12,
			'doctorx_lane_crawlers' => 32,
			'doctorx_lane_answers'  => 12,
		);
		/**
		 * The lane ceilings printed in the nginx lines.
		 *
		 * @param int[] $want Zone => requests open at the same moment.
		 */
		$got = (array) apply_filters( 'doctorx_hardening_lane_ceilings', $want );
		foreach ( $want as $zone => $n ) {
			$want[ $zone ] = isset( $got[ $zone ] ) ? max( 1, min( 10000, (int) $got[ $zone ] ) ) : $n;
		}
		return $want;
	}

	/** The http { } lines of the lanes: which lane a request is in, and one counter zone per lane. */
	private static function lane_http() {
		$h   = array( '', '# Lanes: V visitors not signed in, M signed in, H callbacks, B verified crawlers (answer engines also counted in their own share of B).' );
		$h[] = 'map $http_cookie $doctorx_lane_c {';
		$h[] = '    default "V";';
		$h[] = '    ~*wordpress_logged_in "M";';
		$h[] = '}';
		$h[] = 'map $request_uri $doctorx_lane_u {';
		$h[] = '    default $doctorx_lane_c;';
		foreach ( self::hook_paths() as $p ) {
			$q   = str_replace( '/', '(%2F|/)', preg_quote( rtrim( $p, '/' ), '#' ) );
			$h[] = '    "~*^/wp-json/' . preg_quote( $p, '#' ) . '" "H";';
			$h[] = '    "~*rest_route=(%2F|/)' . $q . '" "H";';
		}
		$h[] = '}';
		$h[] = 'map $doctorx_verified_crawler $doctorx_lane_b {';
		$h[] = '    default $doctorx_lane_u;';
		$h[] = '    1 "B";';
		$h[] = '}';
		$h[] = '# The server itself and the trusted addresses are in no lane.';
		$h[] = 'map $doctorx_ours $doctorx_lane {';
		$h[] = '    default $doctorx_lane_b;';
		$h[] = '    1 "";';
		$h[] = '}';
		$h[] = 'map $doctorx_lane $doctorx_lane_v { default ""; V V; }';
		$h[] = 'map $doctorx_lane $doctorx_lane_m { default ""; M M; }';
		$h[] = 'map $doctorx_lane $doctorx_lane_h { default ""; H H; }';
		$h[] = 'map $doctorx_lane $doctorx_lane_bk { default ""; B B; }';
		$h[] = 'map $http_user_agent $doctorx_answer_ua {';
		$h[] = '    default "";';
		$h[] = '    "~*(PerplexityBot|Perplexity-User|OAI-SearchBot|ChatGPT-User|Claude-SearchBot|Claude-User)" "1";';
		$h[] = '}';
		$h[] = 'map "$doctorx_lane:$doctorx_answer_ua" $doctorx_lane_a { default ""; "B:1" "A"; }';
		$h[] = 'limit_conn_zone $doctorx_lane_v zone=doctorx_lane_visitors:2m;';
		$h[] = 'limit_conn_zone $doctorx_lane_m zone=doctorx_lane_members:1m;';
		$h[] = 'limit_conn_zone $doctorx_lane_h zone=doctorx_lane_hooks:1m;';
		$h[] = 'limit_conn_zone $doctorx_lane_bk zone=doctorx_lane_crawlers:1m;';
		$h[] = 'limit_conn_zone $doctorx_lane_a zone=doctorx_lane_answers:1m;';
		$h[] = 'limit_conn_log_level warn;';
		return $h;
	}

	/** wp-config.php lines for a site behind a TLS-ending proxy. */
	public static function wp_config_lines() {
		return "// DoctorX Hardening: HTTPS behind a proxy (put above \"That's all, stop editing\"; remove to undo).\nif ( isset( \$_SERVER['HTTP_X_FORWARDED_PROTO'] ) && 'https' === strtolower( \$_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) {\n\t\$_SERVER['HTTPS'] = 'on';\n}\n";
	}

	/** The header a page may send for itself: then ours is left out, so the browser never gets two. */
	const PAGE_OWN = 'Permissions-Policy';

	/** The headers every page gets (Permissions-Policy only where the page sent none of its own). */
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

	/** The crawler address lists the engines publish. A required one that fails keeps the old file. */
	public static function crawler_feeds() {
		return array(
			'required' => array(
				'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
				'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
				'https://www.bing.com/toolbox/bingbot.json',
			),
			'optional' => array(
				'https://search.developer.apple.com/applebot.json',
				'https://duckduckgo.com/duckduckbot.json',
				'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
				'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
				'https://openai.com/searchbot.json',
				'https://openai.com/chatgpt-user.json',
				'https://openai.com/gptbot.json',
				'https://www.perplexity.ai/perplexitybot.json',
				'https://www.perplexity.ai/perplexity-user.json',
			),
		);
	}

	/**
	 * The script that keeps the crawler list (and the Cloudflare list) current. Uses curl and PHP, which every
	 * WordPress server has.
	 *
	 * @param bool $cloudflare Also write the Cloudflare allow list.
	 * @return string
	 */
	public static function crawler_script( $cloudflare = false ) {
		$feeds = self::crawler_feeds();
		$sh    = "#!/bin/sh\n# DoctorX Hardening: refresh the verified crawler addresses for nginx (run once now, then weekly from cron, as root).\n";
		$sh   .= "# Writes /etc/nginx/conf.d/doctorx-crawlers.inc" . ( $cloudflare ? ' and doctorx-cloudflare-allow.inc' : '' ) . ", tests nginx, reloads it; keeps the old file when a download fails.\n";
		$sh   .= "# Google and Bing are required (each list must hold addresses). Google user-triggered fetchers, Apple, DuckDuckGo, OpenAI and Perplexity are added when they download.\nset -u\nD=/etc/nginx/conf.d\nT=\$(mktemp -d)\n";
		$sh   .= "ok=1\nn=0\nfor u in " . implode( ' ', $feeds['required'] ) . "; do\n  n=\$((n+1)); curl -fsSL --max-time 30 -o \"\$T/r\$n.json\" \"\$u\" || ok=0\ndone\n";
		$sh   .= "[ \"\$ok\" = 1 ] || { echo 'a crawler list could not be downloaded: the old file stays'; rm -rf \"\$T\"; exit 1; }\n";
		$sh   .= "for u in " . implode( ' ', $feeds['optional'] ) . "; do\n  n=\$((n+1)); curl -fsSL --max-time 30 -o \"\$T/o\$n.json\" \"\$u\" || { echo \"left out for now: \$u\"; rm -f \"\$T/o\$n.json\"; }\ndone\n";
		$sh   .= "php -r '\$out = array(); foreach (array_slice(\$argv, 1) as \$f) { \$j = json_decode((string) file_get_contents(\$f), true); \$got = 0; foreach ((array) (\$j[\"prefixes\"] ?? array()) as \$p) { foreach ((is_array(\$p) ? array(\$p[\"ipv4Prefix\"] ?? \"\", \$p[\"ipv6Prefix\"] ?? \"\") : array(\$p)) as \$c) { if (preg_match(\"~^[0-9a-f:.]+/[0-9]+\\\$~i\", (string) \$c)) { \$out[\$c] = 1; \$got++; } } } if (0 === \$got && \"r\" === substr(basename(\$f), 0, 1)) { fwrite(STDERR, \"no addresses in a required list\\n\"); exit(1); } } if (count(\$out) < 10) { fwrite(STDERR, \"too few ranges\\n\"); exit(1); } foreach (array_keys(\$out) as \$c) { echo \$c, \" 1;\\n\"; }' \"\$T\"/*.json > \"\$T/doctorx-crawlers.inc\" || { rm -rf \"\$T\"; exit 1; }\n";
		if ( $cloudflare ) {
			$sh .= "{ curl -fsS --max-time 30 https://www.cloudflare.com/ips-v4; echo; curl -fsS --max-time 30 https://www.cloudflare.com/ips-v6; } | grep -E '^[0-9a-f:.]+/[0-9]+\$' | sed 's/^/allow /; s/\$/;/' > \"\$T/doctorx-cloudflare-allow.inc\"\n"; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- text of a script the owner runs on the server: nothing is loaded into a page.
			$sh .= "[ \$(wc -l < \"\$T/doctorx-cloudflare-allow.inc\") -ge 10 ] || { echo 'the Cloudflare list looks wrong: the old file stays'; rm -rf \"\$T\"; exit 1; }\n";
		}
		$sh .= "for f in \"\$T\"/*.inc; do b=\$(basename \"\$f\"); [ -f \"\$D/\$b\" ] && cp \"\$D/\$b\" \"\$D/\$b.prev\"; cp \"\$f\" \"\$D/\$b\"; done\n";
		$sh .= "if nginx -t 2>/dev/null; then systemctl reload nginx || nginx -s reload; else for f in \"\$T\"/*.inc; do b=\$(basename \"\$f\"); [ -f \"\$D/\$b.prev\" ] && cp \"\$D/\$b.prev\" \"\$D/\$b\"; done; echo 'nginx did not accept the new lists: the old ones are back'; fi\nrm -rf \"\$T\"\n";
		return $sh;
	}
}
