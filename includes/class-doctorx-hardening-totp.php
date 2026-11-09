<?php
/**
 * One-time codes from an authenticator app (TOTP, RFC 6238, built on HOTP, RFC 4226), the
 * Base32 spelling of the shared secret those apps expect (RFC 4648), and backup codes.
 *
 * Six digits, a new code every 30 seconds, HMAC-SHA-1: the settings every authenticator app
 * understands. A code is accepted for the 30 seconds it belongs to, for the 30 seconds before
 * (RFC 6238, section 5.2: "at most one time step is allowed as the network delay") and for
 * the 30 seconds after (section 6, for a phone whose clock runs a little ahead), and never
 * twice (section 5.2: the verifier "MUST NOT accept the second attempt"): the caller remembers
 * the last step used.
 *
 * Nothing here talks to WordPress, so it can be checked against the standards' own test values.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

final class DoctorX_Hardening_TOTP {

	const DIGITS = 6;
	const PERIOD = 30;
	const DRIFT  = 1;

	/** The Base32 alphabet (RFC 4648, section 6). */
	const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/** Letters and digits for backup codes: none that can be mistaken for another (no 0, O, 1, I, L). */
	const CODE_CHARS  = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
	const CODE_LENGTH = 16;

	/**
	 * Bytes as Base32, without padding (authenticator apps take it that way).
	 *
	 * @param string $bytes Raw bytes.
	 * @return string
	 */
	public static function base32_encode( $bytes ) {
		$bytes = (string) $bytes;
		$out   = '';
		$buf   = 0;
		$bits  = 0;
		for ( $i = 0, $n = strlen( $bytes ); $i < $n; $i++ ) {
			$buf   = ( ( $buf << 8 ) | ord( $bytes[ $i ] ) ) & 0xFFFF;
			$bits += 8;
			while ( $bits >= 5 ) {
				$bits -= 5;
				$out  .= self::B32[ ( $buf >> $bits ) & 0x1F ];
			}
		}
		if ( $bits > 0 ) {
			$out .= self::B32[ ( $buf << ( 5 - $bits ) ) & 0x1F ];
		}
		return $out;
	}

	/**
	 * Base32 back to bytes. Spaces, dashes, padding and lower case are accepted, because people
	 * type secrets by hand.
	 *
	 * @param string $text Base32.
	 * @return string Raw bytes; '' when the text holds a character that is not Base32.
	 */
	public static function base32_decode( $text ) {
		$text = strtoupper( (string) preg_replace( '/[\s=-]+/', '', (string) $text ) );
		if ( '' === $text || preg_match( '/[^A-Z2-7]/', $text ) ) {
			return '';
		}
		$out  = '';
		$buf  = 0;
		$bits = 0;
		for ( $i = 0, $n = strlen( $text ); $i < $n; $i++ ) {
			$buf   = ( ( $buf << 5 ) | strpos( self::B32, $text[ $i ] ) ) & 0xFFFF;
			$bits += 5;
			if ( $bits >= 8 ) {
				$bits -= 8;
				$out  .= chr( ( $buf >> $bits ) & 0xFF );
			}
		}
		return $out;
	}

	/**
	 * A new secret: 160 random bits (the length RFC 4226, section 4, recommends), as Base32.
	 *
	 * @return string 32 characters.
	 */
	public static function new_secret() {
		return self::base32_encode( random_bytes( 20 ) );
	}

	/**
	 * The code for a counter value (HOTP, RFC 4226, section 5.3).
	 *
	 * @param string $key     The secret, raw bytes.
	 * @param int    $counter Counter (for TOTP: the number of 30-second steps since 1970).
	 * @param int    $digits  Digits in the code.
	 * @return string The code, with leading zeros.
	 */
	public static function hotp( $key, $counter, $digits = self::DIGITS ) {
		$counter = (int) $counter;
		// The counter as eight bytes, most significant first.
		$msg  = pack( 'N2', ( $counter >> 32 ) & 0xFFFFFFFF, $counter & 0xFFFFFFFF );
		$hash = hash_hmac( 'sha1', $msg, (string) $key, true );
		$at   = ord( $hash[19] ) & 0x0F;
		$num  = ( ( ord( $hash[ $at ] ) & 0x7F ) << 24 ) | ( ord( $hash[ $at + 1 ] ) << 16 ) | ( ord( $hash[ $at + 2 ] ) << 8 ) | ord( $hash[ $at + 3 ] );
		return str_pad( (string) ( $num % ( 10 ** (int) $digits ) ), (int) $digits, '0', STR_PAD_LEFT );
	}

	/**
	 * The 30-second step a moment belongs to.
	 *
	 * @param int $time Unix time.
	 * @return int
	 */
	public static function step( $time ) {
		return (int) floor( (int) $time / self::PERIOD );
	}

	/**
	 * Check a code against a secret.
	 *
	 * @param string $secret   The secret, Base32.
	 * @param string $code     What the person typed.
	 * @param int    $time     Unix time now.
	 * @param int    $used     The last step a code was accepted for (0 = none yet). A code for
	 *                         that step or an earlier one is refused: no code works twice.
	 * @return int The step the code belongs to (to be remembered as $used); 0 when it is wrong,
	 *             malformed, or was used already.
	 */
	public static function check( $secret, $code, $time, $used = 0 ) {
		$code = (string) preg_replace( '/[\s-]+/', '', (string) $code ); // Some apps show the code as "123 456" or "123-456".
		$key  = self::base32_decode( $secret );
		if ( '' === $key || ! preg_match( '/^\d{' . self::DIGITS . '}$/', $code ) ) {
			return 0;
		}
		$now   = self::step( $time );
		$found = 0;
		// Every candidate is compared, in the same time whichever one matches.
		for ( $i = -self::DRIFT; $i <= self::DRIFT; $i++ ) {
			if ( hash_equals( self::hotp( $key, $now + $i ), $code ) && $now + $i > (int) $used ) {
				$found = max( $found, $now + $i );
			}
		}
		return $found;
	}

	/**
	 * What an authenticator app reads from the QR code (the "Key Uri Format" the apps share).
	 *
	 * @param string $secret  The secret, Base32.
	 * @param string $account Who it is for (their username or email address).
	 * @param string $issuer  The site's name.
	 * @return string
	 */
	public static function uri( $secret, $account, $issuer ) {
		// A colon separates the two in the label, so neither may hold one.
		$issuer  = trim( (string) preg_replace( '/[\s:]+/', ' ', (string) $issuer ) );
		$account = trim( (string) preg_replace( '/[\s:]+/', ' ', (string) $account ) );
		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account )
			. '?secret=' . rawurlencode( (string) $secret )
			. '&issuer=' . rawurlencode( $issuer )
			. '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
	}

	/**
	 * New backup codes: ten of them, sixteen characters each, written XXXX-XXXX-XXXX-XXXX.
	 * Sixteen characters out of 31 is about 79 bits: too many to guess, and too many to find
	 * by trying every code against a stolen copy of its hash.
	 *
	 * @param int $n How many.
	 * @return string[]
	 */
	public static function new_backup_codes( $n = 10 ) {
		$out   = array();
		$chars = self::CODE_CHARS;
		$max   = strlen( $chars ) - 1;
		for ( $i = 0; $i < (int) $n; $i++ ) {
			$code = '';
			for ( $k = 0; $k < self::CODE_LENGTH; $k++ ) {
				$code .= $chars[ random_int( 0, $max ) ];
			}
			$out[] = implode( '-', str_split( $code, 4 ) );
		}
		return $out;
	}

	/**
	 * A backup code as it is compared: capitals, no dashes or spaces. '' when it cannot be one.
	 *
	 * @param string $typed What the person typed.
	 * @return string Sixteen characters, or ''.
	 */
	public static function clean_backup_code( $typed ) {
		$code = strtoupper( (string) preg_replace( '/[\s-]+/', '', (string) $typed ) );
		return preg_match( '/^[' . self::CODE_CHARS . ']{' . self::CODE_LENGTH . '}$/', $code ) ? $code : '';
	}
}
