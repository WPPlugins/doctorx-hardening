<?php
/**
 * Things a person is in the middle of, kept in the database with their own end time.
 *
 * A sign-in waiting for its code, the backup codes waiting to be shown once, a preview waiting
 * for "Apply", the note shown after a button: each was a transient before 0.7.1. On a site with a
 * persistent object cache a transient lives only in the cache, so a cache flush (or a cache that
 * drops entries early) lost them half way. Now each is a row of its own (a non-autoloaded option,
 * or user meta of the account it belongs to) with its end time stored beside it and checked on
 * every read. Rows past their end time are removed when read, when a new one is kept, and by the
 * daily job. (Idea from BuyRealty, logic only.)
 *
 * Plain caches (lists worked out again on a miss) stay transients.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

/** Durable short-lived rows. */
class DoctorX_Hardening_Hold {

	/** Option name prefix of a row that belongs to no signed-in account yet (+ a sha256 hash). Never autoloaded. */
	const OPTION = 'drxh_hold_';

	/** User meta key prefix of a row that belongs to one account (+ the row's name). */
	const META = '_drxh_hold_';

	/** Option that lists the rows kept and their end times, so that rows never read again are removed too. No secrets in it. */
	const INDEX = 'drxh_hold_index';

	/** The names of the rows kept on accounts (for the uninstaller). */
	const NAMES = array( 'show', 'reset', 'cf', 'cf_office', 'cf_stale', 'guard_msg', 'sectest', 'said', 'imported', 'backfilled', 'stopped', 'places_msg', 'front_msg', 'signin_msg', 'scan_msg', 'fw_msg' );

	/**
	 * Name of the account's own list of its sign-ins waiting for a code (one meta row per sign-in, only the
	 * hash). Rows are only ever added and removed one by one, so two sign-ins at once cannot lose one: a
	 * sign-in row the shared list missed is still found and removed when that account next signs in, so what
	 * can stay is at most a few rows per account, never more with time (review 1).
	 */
	const MINE = 'ch';

	/**
	 * The meta key of a row on an account. On a multisite network each site keeps its own: a note or a
	 * Cloudflare preview belongs to the site it was made on (user meta is the same on every site).
	 *
	 * @param string $name Row name.
	 * @return string
	 */
	public static function meta_key( $name ) {
		return self::META . ( is_multisite() ? (int) get_current_blog_id() . '_' : '' ) . $name;
	}

	/**
	 * WordPress notes every option it looked for and did not find, and every option deleted, in one
	 * list kept in the object cache ("notoptions"). With a persistent object cache that list stays, so a
	 * name made of a random value (a sign-in, or any value a stranger puts in the address) would make it
	 * grow without end. Take the name out again (review 1).
	 *
	 * @param string $option Option name.
	 */
	private static function forget( $option ) {
		$no = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $no ) && isset( $no[ $option ] ) ) {
			unset( $no[ $option ] );
			wp_cache_set( 'notoptions', $no, 'options' );
		}
	}

	/** Hooks. */
	public static function init() {
		add_action( 'doctorx_hardening_daily', array( __CLASS__, 'daily' ) );
	}

	/** The daily job: rows past their end time go. */
	public static function daily() {
		self::sweep( true );
	}

	/**
	 * A row as kept: the value and its end time.
	 *
	 * @param mixed $value Value.
	 * @param int   $ttl   Seconds it is good for.
	 * @return array
	 */
	private static function wrap( $value, $ttl ) {
		return array(
			'until' => time() + max( 1, (int) $ttl ),
			'v'     => $value,
		);
	}

	/**
	 * The value of a row while it is good.
	 *
	 * @param mixed $row As read.
	 * @return mixed|null Null when there is none or its time is over.
	 */
	private static function open( $row ) {
		if ( ! is_array( $row ) || ! isset( $row['until'] ) || ! array_key_exists( 'v', $row ) || (int) $row['until'] <= time() ) {
			return null;
		}
		return $row['v'];
	}

	/**
	 * Note a row in the index (and clear out what is over while at it).
	 *
	 * @param string $entry 'o:<hash>' or 'u:<user id>:<name>'.
	 * @param int    $until End time.
	 */
	private static function note( $entry, $until ) {
		$index           = self::sweep( false );
		$index[ $entry ] = (int) $until;
		update_option( self::INDEX, $index, false );
	}

	/**
	 * Remove every row whose time is over.
	 *
	 * @param bool $save Whether to save the index (false when the caller saves it).
	 * @return array The index of rows still good.
	 */
	public static function sweep( $save = true ) {
		$index = get_option( self::INDEX, array() );
		$index = is_array( $index ) ? $index : array();
		$now   = time();
		$kept  = array();
		foreach ( $index as $entry => $until ) {
			$entry = (string) $entry;
			if ( (int) $until > $now ) {
				$kept[ $entry ] = (int) $until;
				continue;
			}
			$part = explode( ':', $entry, 3 );
			if ( 'o' === $part[0] && isset( $part[1] ) && preg_match( '/^[a-f0-9]{64}$/', $part[1] ) ) {
				self::get( $part[1] ); // Removes it when its time is over.
			} elseif ( 'u' === $part[0] && isset( $part[2] ) && in_array( $part[2], self::NAMES, true ) ) {
				self::get_for( (int) $part[1], $part[2] ); // Removes it when its time is over.
			}
		}
		if ( true === $save ) {
			if ( count( $kept ) !== count( $index ) ) {
				if ( $kept ) {
					update_option( self::INDEX, $kept, false );
				} else {
					delete_option( self::INDEX );
					self::forget( self::INDEX );
				}
			}
		}
		return $kept;
	}

	/**
	 * Remove an account's sign-ins waiting for a code that are over, and their entries in its own list.
	 *
	 * @param int $user_id Account.
	 */
	private static function tidy( $user_id ) {
		$key = self::meta_key( self::MINE );
		foreach ( (array) get_user_meta( $user_id, $key, false ) as $hash ) {
			if ( ! is_string( $hash ) || null === self::get( $hash ) ) {
				delete_user_meta( $user_id, $key, $hash );
			}
		}
	}

	/**
	 * Keep a row named by a hash (a sign-in waiting for its code: nobody is signed in yet).
	 *
	 * @param string $hash    sha256 hex of a random value only the person has.
	 * @param mixed  $value   Value.
	 * @param int    $ttl     Seconds.
	 * @param int    $user_id The account it is for (0: none): noted in that account's own list too.
	 * @return bool
	 */
	public static function put( $hash, $value, $ttl, $user_id = 0 ) {
		$hash = (string) $hash;
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $hash ) ) {
			return false;
		}
		$row = self::wrap( $value, $ttl );
		$ok  = add_option( self::OPTION . $hash, $row, '', false ); // Never autoloaded. A new random value: there is no row by that name.
		if ( $ok ) {
			self::note( 'o:' . $hash, $row['until'] );
			if ( (int) $user_id > 0 ) {
				self::tidy( (int) $user_id );
				add_user_meta( (int) $user_id, self::meta_key( self::MINE ), $hash ); // Added on its own: never lost to a write at the same moment.
			}
		}
		return $ok;
	}

	/**
	 * A row named by a hash, while it is good.
	 *
	 * @param string $hash sha256 hex.
	 * @return mixed|null
	 */
	public static function get( $hash ) {
		$hash = (string) $hash;
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $hash ) ) {
			return null;
		}
		$row = get_option( self::OPTION . $hash, null );
		$v   = self::open( $row );
		if ( null === $v && null !== $row ) {
			delete_option( self::OPTION . $hash ); // Over: removed on read.
		}
		if ( null === $v ) {
			self::forget( self::OPTION . $hash );
		}
		return $v;
	}

	/**
	 * Remove a row named by a hash.
	 *
	 * @param string $hash sha256 hex.
	 * @return bool Whether this call removed it (of two requests at once, only one does).
	 */
	public static function drop( $hash ) {
		$hash = (string) $hash;
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $hash ) ) {
			return false;
		}
		$done = delete_option( self::OPTION . $hash ); // True only for the request whose DELETE removed the row.
		self::forget( self::OPTION . $hash );
		return $done;
	}

	/**
	 * Keep a row on an account.
	 *
	 * @param int    $user_id Account.
	 * @param string $name    One of NAMES.
	 * @param mixed  $value   Value.
	 * @param int    $ttl     Seconds.
	 * @return bool
	 */
	public static function put_for( $user_id, $name, $value, $ttl ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! in_array( $name, self::NAMES, true ) ) {
			return false;
		}
		$row = self::wrap( $value, $ttl );
		$ok  = false !== update_user_meta( $user_id, self::meta_key( $name ), $row );
		if ( $ok ) {
			self::note( 'u:' . $user_id . ':' . $name, $row['until'] );
		}
		return $ok;
	}

	/**
	 * A row on an account, while it is good.
	 *
	 * @param int    $user_id Account.
	 * @param string $name    One of NAMES.
	 * @return mixed|null
	 */
	public static function get_for( $user_id, $name ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! in_array( $name, self::NAMES, true ) ) {
			return null;
		}
		$row = get_user_meta( $user_id, self::meta_key( $name ), true );
		$v   = self::open( $row );
		if ( null === $v && '' !== $row ) {
			delete_user_meta( $user_id, self::meta_key( $name ) ); // Over: removed on read.
		}
		return $v;
	}

	/**
	 * A row on an account, read once: removed as it is read. Of two requests at once, only the one
	 * whose removal took the row gets it (backup codes are shown once).
	 *
	 * @param int    $user_id Account.
	 * @param string $name    One of NAMES.
	 * @return mixed|null
	 */
	public static function take_for( $user_id, $name ) {
		$v = self::get_for( $user_id, $name );
		return null !== $v && self::drop_for( $user_id, $name ) ? $v : null;
	}

	/**
	 * Remove a row on an account.
	 *
	 * @param int    $user_id Account.
	 * @param string $name    One of NAMES.
	 * @return bool Whether this call removed it.
	 */
	public static function drop_for( $user_id, $name ) {
		return (int) $user_id > 0 && in_array( $name, self::NAMES, true ) && delete_user_meta( (int) $user_id, self::meta_key( $name ) );
	}
}
