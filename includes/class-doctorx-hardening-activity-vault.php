<?php
/**
 * Sealed secrets of the activity record: webhook addresses (Slack, Discord, Teams), bot tokens (Telegram), API keys
 * (Datadog, Splunk, ipinfo.io, Google Maps), signing secrets and database passwords. Each is sealed with
 * libsodium's secretbox under a key made from this site's own salts (wp-config.php), kept in one option that is
 * never loaded on a page view (autoload off), and opened only at the moment it is used. A screen never shows a
 * secret again: it says that one is kept and offers a field to replace it.
 *
 * If the site's salts change, sealed secrets cannot be opened any more: the screen then says so and asks for them
 * again (nothing is sent with a secret that does not open).
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_Activity_Vault {

	const OPTION = 'doctorx_hardening_activity_secrets';

	/** @return string 32 bytes made from the site's salts. */
	private static function key() {
		$salt = ( defined( 'AUTH_KEY' ) ? AUTH_KEY : '' ) . '|' . ( defined( 'SECURE_AUTH_SALT' ) ? SECURE_AUTH_SALT : '' ) . '|' . wp_salt( 'auth' );
		return hash( 'sha256', 'doctorx-hardening-activity-vault|' . $salt, true );
	}

	/**
	 * Seal a value.
	 *
	 * @param string $plain The secret.
	 * @return string Base64 text: "s1:" + nonce + box (sodium), or "o1:" + iv + tag + text (OpenSSL, when sodium is missing).
	 */
	public static function seal( $plain ) {
		$plain = (string) $plain;
		if ( function_exists( 'sodium_crypto_secretbox' ) ) {
			$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			return 's1:' . base64_encode( $nonce . sodium_crypto_secretbox( $plain, $nonce, self::key() ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		}
		$iv  = random_bytes( 12 );
		$tag = '';
		$ct  = openssl_encrypt( $plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag );
		return 'o1:' . base64_encode( $iv . $tag . $ct ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Open a sealed value.
	 *
	 * @param string $sealed What seal() gave.
	 * @return string|null Null when it does not open (another site's salts, damaged).
	 */
	public static function open( $sealed ) {
		$sealed = (string) $sealed;
		$raw    = base64_decode( (string) substr( $sealed, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $raw ) {
			return null;
		}
		if ( 0 === strpos( $sealed, 's1:' ) && function_exists( 'sodium_crypto_secretbox_open' ) ) {
			if ( strlen( $raw ) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES ) {
				return null;
			}
			$out = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::key() );
			return false === $out ? null : $out;
		}
		if ( 0 === strpos( $sealed, 'o1:' ) && strlen( $raw ) >= 28 ) {
			$out = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ) );
			return false === $out ? null : $out;
		}
		return null;
	}

	/** @return array id => sealed. */
	private static function all() {
		$v = get_option( self::OPTION, array() );
		return is_array( $v ) ? $v : array();
	}

	/**
	 * Keep a secret (an empty value removes it).
	 *
	 * @param string $id    Name, such as "alert:abc123:url".
	 * @param string $plain The secret.
	 */
	public static function put( $id, $plain ) {
		$all = self::all();
		if ( '' === (string) $plain ) {
			unset( $all[ $id ] );
		} else {
			$all[ $id ] = self::seal( $plain );
		}
		update_option( self::OPTION, $all, false );
	}

	/**
	 * A kept secret, opened.
	 *
	 * @param string $id Name.
	 * @return string '' when none is kept or it does not open.
	 */
	public static function get( $id ) {
		$all = self::all();
		if ( ! isset( $all[ $id ] ) ) {
			return '';
		}
		$v = self::open( $all[ $id ] );
		return null === $v ? '' : $v;
	}

	/**
	 * What the screen may say about a secret: none kept, kept, or kept but it does not open here.
	 *
	 * @param string $id Name.
	 * @return string 'none', 'kept', 'broken'.
	 */
	public static function state( $id ) {
		$all = self::all();
		if ( ! isset( $all[ $id ] ) ) {
			return 'none';
		}
		return null === self::open( $all[ $id ] ) ? 'broken' : 'kept';
	}

	/**
	 * Remove every secret whose name starts with a prefix (a destination removed).
	 *
	 * @param string $prefix Such as "alert:abc123:".
	 */
	public static function forget( $prefix ) {
		$all = self::all();
		foreach ( array_keys( $all ) as $k ) {
			if ( 0 === strpos( (string) $k, (string) $prefix ) ) {
				unset( $all[ $k ] );
			}
		}
		update_option( self::OPTION, $all, false );
	}
}
