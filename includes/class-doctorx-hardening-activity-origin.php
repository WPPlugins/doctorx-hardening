<?php
/**
 * Where an event came from, beyond the address: the WP-CLI command and the server account that ran it (never
 * the command's arguments), and an AI agent when the request says it is one (Simple History 5.36 records the same,
 * under the same detail names). Also: pausing the record (as Simple History's simple_history/pause and
 * simple_history/resume actions), and the optional copy of every event in a daily log file.
 *
 * Asked only while an event is written.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Origin {

	/** Browser names of AI agents and their tools (Simple History's list). */
	const AI_AGENTS = array(
		'/claude-code\//i'          => 'Claude Code',
		'/claude-user\//i'          => 'Claude',
		'/claude-searchbot\//i'     => 'Claude (search)',
		'/claudebot\//i'            => 'ClaudeBot',
		'/\bclaude-web\b/i'         => 'Claude (web)',
		'/\bAnthropic[\/\s-]/i'     => 'Anthropic',
		'/chatgpt-user\//i'         => 'ChatGPT',
		'/oai-searchbot\//i'        => 'OpenAI (search)',
		'/\bGPTBot\b/i'             => 'GPTBot',
		'/\bOpenAI[\/\s-]/i'        => 'OpenAI',
		'/perplexity-user\//i'      => 'Perplexity AI',
		'/perplexitybot\//i'        => 'PerplexityBot (crawler)',
		'/meta-externalagent\//i'   => 'Meta AI',
		'/meta-externalfetcher\//i' => 'Meta AI',
		'/google-cloudvertexbot/i'  => 'Google Vertex AI',
		'/\bGoogleOther\b/i'        => 'Google AI',
		'/\bBytespider\b/i'         => 'Bytespider',
		'/amazonbot\//i'            => 'Amazonbot',
		'/cursor-agent\//i'         => 'Cursor',
		'/modelcontextprotocol\//i' => 'MCP client',
		'/\bmcp[-\/]/i'             => 'MCP client',
	);

	/** @var bool Recording paused for the rest of this request. */
	private static $paused = false;

	/** @var array|null What was found for this request (asked once). */
	private static $found = null;

	public static function pause() {
		self::$paused = true;
	}

	public static function resume() {
		self::$paused = false;
	}

	/** @return bool */
	public static function paused() {
		return self::$paused;
	}

	/**
	 * The origin details for the event being written.
	 *
	 * @return array Context keys.
	 */
	public static function context() {
		if ( null !== self::$found ) {
			return self::$found;
		}
		$c = array();
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$cmd = self::cli_command();
			if ( '' !== $cmd ) {
				$c['_cli_command'] = $cmd;
			}
			if ( function_exists( 'posix_geteuid' ) && function_exists( 'posix_getpwuid' ) ) {
				$pw = posix_getpwuid( posix_geteuid() );
				if ( is_array( $pw ) && isset( $pw['name'] ) && preg_match( '/^[a-z_][a-z0-9_.-]{0,31}$/i', $pw['name'] ) ) {
					$c['_cli_process_user'] = $pw['name'];
				}
			}
			$sudo = getenv( 'SUDO_USER' );
			if ( is_string( $sudo ) && preg_match( '/^[a-z_][a-z0-9_.-]{0,31}$/i', $sudo ) ) {
				$c['_cli_sudo_user'] = $sudo;
			}
			$ssh = getenv( 'SSH_CONNECTION' );
			if ( is_string( $ssh ) && '' !== $ssh ) {
				$ip = DoctorX_Hardening_Activity::ip( strtok( $ssh, ' ' ) );
				if ( '' !== $ip ) {
					$c['_cli_ssh_client_ip'] = $ip;
				}
			}
		}
		$ai = self::ai();
		if ( $ai ) {
			$c['_initiator_ai_agent']        = $ai[0];
			$c['_initiator_ai_detected_via'] = $ai[1];
			$c['_initiator_ai_application']  = $ai[2];
		}
		self::$found = $c;
		return $c;
	}

	/** @return string "plugin deactivate": the command's names only, never its arguments. */
	private static function cli_command() {
		if ( ! class_exists( 'WP_CLI', false ) || ! method_exists( 'WP_CLI', 'get_runner' ) ) {
			return '';
		}
		$runner = WP_CLI::get_runner();
		$args   = is_object( $runner ) ? $runner->arguments : array(); // A magic property of WP-CLI's runner: isset() says no.
		$args   = is_array( $args ) ? $args : array();
		$names  = array();
		foreach ( array_slice( $args, 0, 2 ) as $a ) {
			if ( ! is_string( $a ) || ! preg_match( '/^[a-z][a-z0-9-]{0,40}$/', $a ) ) {
				break;
			}
			$names[] = $a;
		}
		return implode( ' ', $names );
	}

	/** @return array|null [ agent, how it was told, application ] */
	private static function ai() {
		$ua  = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 256 ) : '';
		$app = substr( $ua, 0, 64 );
		if ( ! empty( $_SERVER['HTTP_SIGNATURE_AGENT'] ) && is_string( $_SERVER['HTTP_SIGNATURE_AGENT'] ) ) {
			$v    = trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SIGNATURE_AGENT'] ) ), " \"" );
			$host = strtolower( (string) wp_parse_url( $v, PHP_URL_HOST ) );
			$host = 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
			$map  = array( 'chatgpt.com' => 'ChatGPT', 'openai.com' => 'OpenAI', 'claude.ai' => 'Claude', 'anthropic.com' => 'Anthropic' );
			return array( isset( $map[ $host ] ) ? $map[ $host ] : ( '' !== $host ? $host : substr( $v, 0, 64 ) ), 'signature-agent', '' );
		}
		foreach ( array( 'HTTP_X_MCP_CLIENT', 'HTTP_X_SOURCE_APPLICATION' ) as $h ) {
			if ( ! empty( $_SERVER[ $h ] ) && is_string( $_SERVER[ $h ] ) ) {
				return array( substr( trim( sanitize_text_field( wp_unslash( $_SERVER[ $h ] ) ) ), 0, 64 ), 'header', $app );
			}
		}
		if ( '' !== $ua ) {
			foreach ( self::AI_AGENTS as $re => $name ) {
				if ( preg_match( $re, $ua ) ) {
					return array( $name, 'user-agent', $app );
				}
			}
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			if ( getenv( 'CLAUDECODE' ) ) {
				return array( 'Claude Code', 'wp-cli-env', 'wp-cli' );
			}
			$agent = getenv( 'WP_CLI_AI_AGENT' );
			if ( is_string( $agent ) && '' !== $agent ) {
				return array( substr( sanitize_text_field( $agent ), 0, 64 ), 'wp-cli-env', 'wp-cli' );
			}
		}
		return null;
	}

	/* ------------------------------------------------------------------ the log file (optional) */

	/** @return string The folder of the daily log files (inside uploads, closed to the web). */
	public static function file_dir() {
		$up = wp_upload_dir( null, false );
		return trailingslashit( $up['basedir'] ) . 'drxh-activity-logs';
	}

	/**
	 * Add one event to today's file: "2026-10-19 02:15:00 EDT [warning] SimpleUserLogger/user_login_failed: text | who | ip".
	 *
	 * @param object $row The event as stored.
	 */
	public static function to_file( $row ) {
		$dir = self::file_dir();
		if ( ! is_dir( $dir ) ) {
			if ( ! wp_mkdir_p( $dir ) ) {
				return;
			}
			// Closed to the web on Apache and LiteSpeed; elsewhere the random part of each file's name keeps it from being guessed.
			@file_put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
			@file_put_contents( $dir . '/index.php', "<?php\n// Silence.\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
		}
		$key = get_option( 'doctorx_hardening_activity_file_key' );
		if ( ! is_string( $key ) || '' === $key ) {
			$key = wp_generate_password( 16, false );
			update_option( 'doctorx_hardening_activity_file_key', $key, false );
		}
		$format = (string) DoctorX_Hardening_Activity::settings()['file_format'];
		if ( in_array( $format, array( 'jsonl', 'logfmt', 'rfc5424' ), true ) ) {
			// 0.5.0: JSON Lines, logfmt or RFC 5424 (Simple History Premium's file formats). The event is completed with
			// what the text line does not need.
			$row  = (object) array_merge( array( 'id' => 0, 'created_at' => $row->last_at, 'count' => 1, 'ua' => '', 'object_type' => '', 'object_id' => 0, 'object_name' => '', 'names' => '' ), (array) $row );
			$line = DoctorX_Hardening_Activity_Forward::format( $row, $format );
		} else {
			$line = DoctorX_Hardening_Activity::when( $row->last_at, 'Y-m-d H:i:s T' ) . ' [' . $row->level . '] ' . $row->logger . '/' . $row->message_key . ': ' . DoctorX_Hardening_Activity::text( $row ) . ' | ' . DoctorX_Hardening_Activity::who( $row ) . ( '' !== (string) $row->ip ? ' | ' . $row->ip : '' ) . ( '' !== (string) $row->xff ? ' (' . $row->xff . ')' : '' ) . ( 'web' !== $row->via ? ' | ' . $row->via : '' );
		}
		$line = str_replace( array( "\r", "\n", "\t" ), ' ', DoctorX_Hardening_Activity::clean( $line ) ) . "\n"; // No control character reaches a terminal that shows the file.
		@file_put_contents( $dir . '/activity-' . wp_date( 'Y-m-d' ) . '-' . $key . '.log', $line, FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
	}

	/** Remove log files older than the kept days. */
	public static function purge_files( $days ) {
		$dir = self::file_dir();
		if ( $days <= 0 || ! is_dir( $dir ) ) {
			return;
		}
		foreach ( (array) glob( $dir . '/activity-*.log' ) as $f ) {
			if ( is_string( $f ) && filemtime( $f ) < time() - $days * DAY_IN_SECONDS ) {
				wp_delete_file( $f );
			}
		}
	}
}
