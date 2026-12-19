<?php
/**
 * DoctorX Hardening firewall: the rules that ship with the plugin.
 *
 * Each rule: id, cat (category), look (where in the request it looks), pat (the pattern), what (plain words for
 * the log), on (shipped switched on or not). A rule may also hold "and" (place => pattern that must also be found)
 * and "not" (place => pattern that must not be found). Places: path, uri, query, args, names, files, filebody, ua,
 * ref, host, method, ctype, headers, cookies, arg:<name>, header:<name>. The settings screen can switch any rule
 * off.
 *
 * Signed-in editors skip every rule that looks at what they send (args, names, query, files, filebody, cookies),
 * so the block editor, REST saves and the media library are never stopped by these rules.
 *
 * @package DoctorX_Hardening
 */

if ( ! defined( 'ABSPATH' ) ) {
	// Outside WordPress only the early start line that DoctorX Hardening writes may load this file.
	if ( ! defined( 'DOCTORX_HARDENING_FW_EARLY' ) ) {
		exit;
	}
}

/**
 * The shipped rules.
 */
final class DoctorX_Hardening_Firewall_Rules {

	/**
	 * Every shipped rule, in the order they are tried.
	 *
	 * @return array
	 */
	public static function all() {
		return array_merge( self::shipped(), self::cve() );
	}

	/**
	 * The categories, with plain words for the settings screen.
	 *
	 * @return array
	 */
	public static function cats() {
		return array(
			'sql'       => 'SQL injection',
			'xss'       => 'Cross-site scripting',
			'traversal' => 'Path traversal and file inclusion',
			'rce'       => 'Remote code and command patterns',
			'upload'    => 'PHP uploads and double extensions',
			'probe'     => 'Probes for backups, logs, secrets and installers',
			'agent'     => 'Attack tools and attacks in headers',
			'cve'       => 'Known plugin exploits',
		);
	}

	/**
	 * The general rules.
	 *
	 * @return array
	 */
	public static function shipped() {
		$body = array( 'args', 'cookies' );
		return array(
			array(
				'id'   => 'sql-union',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/\bunion(?:\s|\/\*.*?\*\/|\+|\()+(?:all(?:\s|\/\*.*?\*\/|\+)+|distinct(?:\s|\/\*.*?\*\/|\+)+)?select(?:\s|\/\*.*?\*\/|\+|\()+(?:null\b|\d+\s*(?:,|--|#|\/\*|$|\bfrom\b)|@@\w+|0x[0-9a-f]+|(?:group_)?concat(?:_ws)?\s*\(|char\s*\(|[\w.`]+\s*(?:,|\bfrom\b))/i',
				'what' => 'A database query joined to the request (UNION SELECT)',
				'on'   => true,
			),
			array(
				'id'   => 'sql-bool',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/[\x27\x22`)]\s*(?:or|and|xor|\|\||&&)\s+[\x27\x22(]?(\w+)[\x27\x22)]?\s*(?:=|<=>|\blike\b)\s*[\x27\x22(]?\1(?:[\x27\x22)\s;#]|--|\/\*|$)/i',
				'what' => 'A test that is always true, used to change a database query',
				'on'   => true,
			),
			array(
				'id'   => 'sql-time',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/\b(?:sleep\s*\(\s*\d+(?:\.\d+)?\s*\)|benchmark\s*\(\s*\d+\s*,|pg_sleep\s*\(\s*\d|waitfor\s+delay\s+[\x27\x22]\d)/i',
				'what' => 'A database command that makes the server wait, used to guess data',
				'on'   => true,
			),
			array(
				'id'   => 'sql-func',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/\b(?:information_schema\s*\.|load_file\s*\(|into\s+(?:out|dump)file\b|extractvalue\s*\(|updatexml\s*\(|mysql\.(?:user|db)\b|@@(?:version|datadir|hostname|basedir)\b|exp\s*\(\s*~)/i',
				'what' => 'A database function used to read data or files',
				'on'   => true,
			),
			array(
				'id'   => 'sql-stack',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/(?:^\s*-?\d+|[\x27\x22)])\s*;\s*(?:(?:drop|truncate|alter|create)\s+(?:table|database|user)\b|delete\s+from\b|insert\s+into\b|update\s+[\w`]+\s+set\b|shutdown\b)/i',
				'what' => 'A second database command added to a value',
				'on'   => true,
			),
			array(
				'id'   => 'sql-order',
				'cat'  => 'sql',
				'look' => $body,
				'pat'  => '/[\x27\x22)]\s*(?:order|group)\s+by\s+\d+\s*(?:--|#|\/\*)/i',
				'what' => 'A database query probe (ORDER BY with a comment)',
				'on'   => true,
			),
			array(
				'id'   => 'xss-script',
				'cat'  => 'xss',
				'look' => array( 'args', 'path', 'cookies' ),
				'pat'  => '/<\/?script\b/i',
				'what' => 'A script tag sent to the site',
				'on'   => true,
			),
			array(
				'id'   => 'xss-event',
				'cat'  => 'xss',
				'look' => array( 'args', 'path' ),
				'pat'  => '/<[a-z][^>]*?[\s\/\x22\x27]on(?:load|error|click|dblclick|auxclick|contextmenu|mouse[a-z]+|pointer[a-z]+|focus(?:in|out)?|blur|key(?:down|up|press)|submit|change|input|toggle|begin|end|animation[a-z]+|transition[a-z]+|wheel|scroll|drag[a-z]*|drop|copy|cut|paste|play|pause|show|start|message|hashchange|pageshow|popstate|resize|unload|beforeunload|abort|select|search|invalid|reset|loadstart|readystatechange)\s*=/i',
				'what' => 'An HTML tag with a script in an event attribute',
				'on'   => true,
			),
			array(
				'id'   => 'xss-uri',
				'cat'  => 'xss',
				'look' => array( 'args' ),
				'pat'  => '/(?:^|[\s\x22\x27=(<,`])\s*(?:java|vb|live)script\s*:(?!\s)/i',
				'what' => 'A script link sent to the site',
				'on'   => true,
			),
			array(
				'id'   => 'xss-tags',
				'cat'  => 'xss',
				'look' => array( 'args', 'path' ),
				'pat'  => '/<(?:iframe|frameset|object|embed|applet|base|meta|svg|math|isindex)\b|-moz-binding\s*:|\bsrcdoc\s*=/i',
				'what' => 'An HTML tag that can run or load code',
				'on'   => true,
			),
			array(
				'id'   => 'trav-deep',
				'cat'  => 'traversal',
				'look' => array( 'args', 'path', 'cookies' ),
				'pat'  => '/(?:\.\.[\/\\\\]){3,}/',
				'what' => 'Three or more steps up the folder tree',
				'on'   => true,
			),
			array(
				'id'   => 'trav-sys',
				'cat'  => 'traversal',
				'look' => array( 'args', 'path', 'cookies' ),
				'pat'  => '/(?:^|[\/\\\\=])(?:etc[\/\\\\](?:passwd|shadow|group)|proc[\/\\\\]self[\/\\\\](?:environ|cmdline|fd)|windows[\/\\\\]win\.ini|boot\.ini)\b/i',
				'what' => 'A request for a system file',
				'on'   => true,
			),
			array(
				'id'   => 'trav-config',
				'cat'  => 'traversal',
				'look' => array( 'args', 'cookies' ),
				'pat'  => '/\.\.[\/\\\\](?:[\w.-]+[\/\\\\])*(?:wp-config\.php|\.htaccess|\.htpasswd|\.env|config\.php|\.user\.ini)\b/i',
				'what' => 'A step up the folder tree to a settings file',
				'on'   => true,
			),
			array(
				'id'   => 'trav-wrapper',
				'cat'  => 'traversal',
				'look' => array( 'args', 'cookies' ),
				'pat'  => '/^\s*(?:php|phar|zip|data|expect|glob|compress\.zlib|compress\.bzip2|ssh2\.\w+)\s*:\/\//i',
				'what' => 'A PHP stream address used to read or run files',
				'on'   => true,
			),
			array(
				'id'   => 'trav-rfi',
				'cat'  => 'traversal',
				'look' => array( 'args' ),
				'pat'  => '/^\s*(?:https?|ftps?):\/\/\S+\.(?:txt|gif|jpe?g|png|php\d?)\?+\s*$/i',
				'what' => 'A remote file address made to be included as code',
				'on'   => true,
			),
			array(
				'id'   => 'trav-null',
				'cat'  => 'traversal',
				'look' => array( 'args', 'path', 'names' ),
				'pat'  => '/\x00/',
				'what' => 'A hidden end-of-text character used to cut a file name',
				'on'   => true,
			),
			array(
				'id'   => 'rce-php',
				'cat'  => 'rce',
				'look' => $body,
				'pat'  => '/\b(?:eval|assert|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(\s*(?:[\x27\x22$`]|base64_decode|gzinflate|str_rot13|chr\s*\()/i',
				'what' => 'PHP code that runs other code',
				'on'   => true,
			),
			array(
				'id'   => 'rce-php-input',
				'cat'  => 'rce',
				'look' => $body,
				'pat'  => '/\b(?:system|exec|include|require|include_once|require_once|file_put_contents|fwrite|fputs|call_user_func(?:_array)?|preg_replace|array_map|usort)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\()/i',
				'what' => 'PHP code that runs what a visitor sends',
				'on'   => true,
			),
			array(
				'id'   => 'rce-fetch',
				'cat'  => 'rce',
				'look' => $body,
				'pat'  => '/(?:[;|`]|\$\(|&&)\s*(?:\/(?:usr\/)?s?bin\/)?(?:wget|curl|fetch|lwp-download|tftp)\s+[^;|`]*?(?:https?|ftp):\/\//i',
				'what' => 'A shell command that downloads a file',
				'on'   => true,
			),
			array(
				'id'   => 'rce-shell',
				'cat'  => 'rce',
				'look' => $body,
				'pat'  => '/(?:[;|`]|\$\(|&&)\s*(?:\/(?:usr\/)?s?bin\/)?(?:(?:ba|z|da|k|c)?sh\s+-[ci]\b|nc(?:at)?\s+(?:-\w+\s+)*-\w*e\b|cat\s+\/etc\/(?:passwd|shadow)|uname\s+-a\b|whoami\b|id\s*(?:;|\||$))/i',
				'what' => 'A shell command added to a value',
				'on'   => true,
			),
			array(
				'id'   => 'rce-jndi',
				'cat'  => 'rce',
				'look' => array( 'args', 'cookies', 'headers', 'path', 'query' ),
				'pat'  => '/\$\{\s*(?:jndi\s*:|j\$\{|\$\{(?:lower|upper|::-|env|sys|date)[^}]*\})/i',
				'what' => 'A Log4j lookup (JNDI) probe',
				'on'   => true,
			),
			array(
				'id'   => 'rce-object',
				'cat'  => 'rce',
				'look' => $body,
				'pat'  => '/(?:^|[;{(:\s\x22])[OC]:\+?\d+:\x22[\w\\\\]+\x22:\d+:\{/',
				'what' => 'A PHP object sent to be unpacked (object injection)',
				'on'   => true,
			),
			array(
				'id'   => 'rce-shellshock',
				'cat'  => 'rce',
				'look' => array( 'headers', 'ua', 'ref', 'cookies' ),
				'pat'  => '/^\s*\(\s*\)\s*\{/',
				'what' => 'A Shellshock probe',
				'on'   => true,
			),
			array(
				'id'   => 'upload-php',
				'cat'  => 'upload',
				'look' => array( 'files' ),
				'pat'  => '/\.(?:php\d?|phtml|pht|phar|phps|pgif|shtml|cgi|asp|aspx|jspx?)(?:[.\s\x00]|$)/i',
				'what' => 'An upload named as a program file, or with a program extension hidden before another one',
				'on'   => true,
			),
			array(
				'id'   => 'upload-config',
				'cat'  => 'upload',
				'look' => array( 'files' ),
				'pat'  => '/^(?:\.htaccess|\.user\.ini|php\.ini|\.htpasswd|web\.config)$/i',
				'what' => 'An upload of a server settings file',
				'on'   => true,
			),
			array(
				'id'   => 'upload-code',
				'cat'  => 'upload',
				'look' => array( 'filebody' ),
				'pat'  => '/<\?php\b|<script\s+language\s*=\s*[\x22\x27]?php|\b(?:eval|assert|system|shell_exec|passthru)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|base64_decode|gzinflate)/i',
				'what' => 'An upload that holds PHP code',
				'on'   => true,
			),
			array(
				'id'   => 'probe-config',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/(?:^|\/)(?:wp-config|config|configuration|settings|database|db|local\.settings|\.?env)\.(?:php|inc|ini|ya?ml|json)(?:\.(?:bak\d?|old|orig|original|save|swp|swo|txt|dist|backup|copy|tmp|zip|tar|gz|\d)|~|-bak|_bak)$|\/\.wp-config\.php\.sw[op]$|\/wp-config\.(?:bak|old|txt|zip|tar|gz|save|orig)$/i',
				'what' => 'A probe for a backup copy of the site settings',
				'on'   => true,
			),
			array(
				'id'   => 'probe-secrets',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/\/\.(?:env(?:\.[\w-]+)?|git|svn|hg|bzr|ds_store|idea|vscode|aws|ssh|docker|htpasswd|bash_history|npmrc|kube)(?:$|\/)/i',
				'what' => 'A probe for hidden files: keys, passwords or source history',
				'on'   => true,
			),
			array(
				'id'   => 'probe-logs',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/\/(?:debug\.log|error_log|php_errors?\.log|sftp-config\.json|phpinfo\.php|wp-content\/uploads\/[^\/]*\.log)$/i',
				'what' => 'A probe for log files or server details',
				'on'   => true,
			),
			array(
				'id'   => 'probe-readme',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/\/wp-content\/(?:plugins|themes)\/[^\/]+\/(?:readme|changelog|changes)\.(?:txt|md|html)$|^\/readme\.html$/i',
				'what' => 'A probe for plugin or theme version notes, used to find old versions',
				'on'   => true,
			),
			array(
				'id'   => 'probe-install',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/\/(?:wp-admin\/(?:install|setup-config)\.php|installer(?:-backup)?\.php|dup-installer\/|adminer(?:-[\d.]+)?(?:-\w+)?\.php|phpmyadmin|pma\/|myadmin\/|wp-content\/(?:backup-db|backups?-?[\w]*|updraft)\/)/i',
				'what' => 'A probe for installers, database tools or backup folders',
				'on'   => true,
			),
			array(
				'id'   => 'probe-uploads-php',
				'cat'  => 'probe',
				'look' => array( 'path' ),
				'pat'  => '/\/wp-content\/uploads\/.*\.(?:php\d?|phtml|phar|pht)(?:$|\/)/i',
				'what' => 'A request for a program file in the uploads folder',
				'on'   => true,
			),
			array(
				'id'   => 'agent-scanner',
				'cat'  => 'agent',
				'look' => array( 'ua' ),
				'pat'  => '/\b(?:sqlmap|nikto|wpscan|acunetix|netsparker|openvas|w3af|havij|dirbuster|gobuster|ffuf|feroxbuster|nuclei|masscan|zgrab|jaeles|whatweb|commix|xsser|arachni|morfeus|zmeu|jorgee|fimap|skipfish|wfuzz|nmap scripting engine|dirb)\b/i',
				'what' => 'A known attack or scanning tool',
				'on'   => true,
			),
			array(
				'id'   => 'agent-inject',
				'cat'  => 'agent',
				'look' => array( 'ua', 'ref', 'headers' ),
				'pat'  => '/<\?php|<\s*script\b|\bunion(?:\s|\/\*.*?\*\/|\+)+select\b|\b(?:wget|curl)\s+-?\w*\s*https?:|\b(?:base64_decode|eval)\s*\(/i',
				'what' => 'Code or a database query hidden in a request header',
				'on'   => true,
			),
			array(
				'id'   => 'agent-traversal',
				'cat'  => 'agent',
				'look' => array( 'headers' ),
				'pat'  => '/(?:\.\.[\/\\\\]){2,}|\/etc\/(?:passwd|shadow)\b|php:\/\/|\x00/i',
				'what' => 'Steps up the folder tree hidden in a request header',
				'on'   => true,
			),
		);
	}

	/**
	 * Known plugin exploits. Easy to extend: one rule per hole, its CVE number in the words.
	 *
	 * @return array
	 */
	public static function cve() {
		return array(
			array(
				'id'   => 'cve-2020-25213',
				'cat'  => 'cve',
				'look' => array( 'path' ),
				'pat'  => '/\/wp-file-manager\/lib\/php\/connector\.minimal\.php$/i',
				'what' => 'WP File Manager upload hole (CVE-2020-25213)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2020-11738',
				'cat'  => 'cve',
				'look' => array( 'arg:action' ),
				'pat'  => '/^duplicator_download$/i',
				'and'  => array( 'args' => '/\.\.[\/\\\\]|wp-config/i' ),
				'what' => 'Duplicator file download hole (CVE-2020-11738)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2014-9734',
				'cat'  => 'cve',
				'look' => array( 'arg:action' ),
				'pat'  => '/^revslider_show_image$/i',
				'and'  => array( 'arg:img' => '/\.php|\.\./i' ),
				'what' => 'Slider Revolution file download hole (CVE-2014-9734)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-role-change',
				'cat'  => 'cve',
				'look' => array( 'names' ),
				'pat'  => '/^(?:[a-z0-9]+_(?:\d+_)?(?:capabilities|user_level)|default_role|users_can_register)$/i',
				'what' => 'An attempt to change a user role or the sign-up settings from outside wp-admin',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2023-28121',
				'cat'  => 'cve',
				'look' => array( 'header:x-wcpay-platform-checkout-user' ),
				'pat'  => '/./',
				'what' => 'WooCommerce Payments sign-in bypass (CVE-2023-28121)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2023-5360',
				'cat'  => 'cve',
				'look' => array( 'arg:action' ),
				'pat'  => '/^wpr_addons_upload_file$/i',
				'what' => 'Royal Elementor Addons upload hole (CVE-2023-5360)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2024-25600',
				'cat'  => 'cve',
				'look' => array( 'path', 'query' ),
				'pat'  => '/bricks\/v1\/render_element/i',
				'what' => 'Bricks Builder code hole (CVE-2024-25600)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2024-27956',
				'cat'  => 'cve',
				'look' => array( 'path' ),
				'pat'  => '/\/wp-automatic\/inc\/csv\.php$/i',
				'what' => 'WP Automatic database hole (CVE-2024-27956)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2023-6553',
				'cat'  => 'cve',
				'look' => array( 'path' ),
				'pat'  => '/\/backup-backup\/includes\/backup-heart\.php$/i',
				'what' => 'Backup Migration code hole (CVE-2023-6553)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2011-4106',
				'cat'  => 'cve',
				'look' => array( 'arg:src' ),
				'pat'  => '/^\s*(?:https?|ftp):\/\//i',
				'and'  => array( 'path' => '/(?:timthumb|thumb|thumbs)\.php$/i' ),
				'what' => 'TimThumb remote file hole (CVE-2011-4106)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2017-9841',
				'cat'  => 'cve',
				'look' => array( 'path' ),
				'pat'  => '/\/vendor\/phpunit\/.*eval-stdin\.php$/i',
				'what' => 'PHPUnit code hole (CVE-2017-9841)',
				'on'   => true,
			),
			array(
				'id'   => 'cve-2018-20062',
				'cat'  => 'cve',
				'look' => array( 'query' ),
				'pat'  => '/\\\\think\\\\app\/invokefunction|invokefunction&function=call_user_func/i',
				'what' => 'ThinkPHP code hole probe (CVE-2018-20062)',
				'on'   => true,
			),
			array(
				'id'   => 'shell-names',
				'cat'  => 'cve',
				'look' => array( 'path' ),
				'pat'  => '/\/(?:alfacgiapi|alfa_data|cgialfa)(?:\/|$)|\/(?:wso\d*|c99|r57|b374k|xleet|marijuana|indoxploit|leafmailer\d*|gel4y|wp-l0gin|xmrlpc|alfa-?rex\d*|priv8)\.php$/i',
				'what' => 'A request for a known web shell',
				'on'   => true,
			),
		);
	}
}
