<?php
/**
 * TSI Visitor Blocker – Core blocking logic
 *
 * @package TSI_Visitor_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ==============================
// GET SETTINGS
// ==============================
function tsivibl_get_settings() {
	$list_fields = [
		'blocked_ips',
		'blocked_subnets',
		'blocked_emails',
		'blocked_domains',
		'blocked_countries',
		'blocked_agents',
	];
	$settings = [];
	foreach ( $list_fields as $field ) {
		$val = get_option( 'tsivibl_' . $field, [] );
		if ( is_string( $val ) ) {
			$val = array_filter( array_map( 'trim', explode( "\n", $val ) ) );
			$val = array_values( $val );
		} elseif ( ! is_array( $val ) ) {
			$val = [];
		}
		$settings[ $field ] = $val;
	}

	$settings['enable_ip_block']      = (int) get_option( 'tsivibl_enable_ip_block', 1 );
	$settings['enable_country_block'] = (int) get_option( 'tsivibl_enable_country_block', 0 );
	$settings['enable_post_block']    = (int) get_option( 'tsivibl_enable_post_block', 1 );
	$settings['enable_comment_block'] = (int) get_option( 'tsivibl_enable_comment_block', 1 );
	$settings['enable_bot_block']     = (int) get_option( 'tsivibl_enable_bot_block', 0 );
	$settings['enable_rate_limit']    = (int) get_option( 'tsivibl_enable_rate_limit', 0 );
	$settings['enable_abuseipdb']     = (int) get_option( 'tsivibl_enable_abuseipdb', 0 );
	$settings['rate_max']             = max( 1, (int) get_option( 'tsivibl_rate_max', 10 ) );
	$settings['rate_period']          = max( 1, (int) get_option( 'tsivibl_rate_period', 10 ) );
	$settings['abuseipdb_api_key']    = trim( get_option( 'tsivibl_abuseipdb_api_key', '' ) );

	return $settings;
}

// ==============================
// IP IN RANGE (IPv4 + IPv6)
// ==============================
function tsivibl_ip_in_range( $ip, $range ) {
	if ( strpos( $range, '/' ) === false ) {
		return $ip === $range;
	}
	list( $range_ip, $prefix ) = explode( '/', $range, 2 );
	$bin_ip    = inet_pton( $ip );
	$bin_range = inet_pton( $range_ip );
	if ( ! $bin_ip || ! $bin_range ) {
		return false;
	}
	$bytes = ceil( (int) $prefix / 8 );
	return substr( unpack( 'H*', $bin_ip )[1], 0, $bytes * 2 ) ===
	       substr( unpack( 'H*', $bin_range )[1], 0, $bytes * 2 );
}

// ==============================
// RECURSIVE CHECK FOR EMAILS & DOMAINS
// ==============================
function tsivibl_recursive_check( $data, $blocked_domains, $blocked_emails ) {
	foreach ( $data as $value ) {
		if ( is_array( $value ) ) {
			if ( tsivibl_recursive_check( $value, $blocked_domains, $blocked_emails ) ) {
				return true;
			}
		} elseif ( is_string( $value ) ) {
			foreach ( $blocked_domains as $domain ) {
				if ( stripos( $value, $domain ) !== false ) {
					return true;
				}
			}
			if ( filter_var( $value, FILTER_VALIDATE_EMAIL ) ) {
				$email  = strtolower( trim( $value ) );
				$domain = substr( strrchr( $email, '@' ), 1 );
				if ( in_array( $email, $blocked_emails, true ) || in_array( $domain, $blocked_domains, true ) ) {
					return true;
				}
			}
		}
	}
	return false;
}

// ==============================
// EXTENSIBILITY HOOKS (for Pro version)
// ==============================
add_filter( 'tsivibl_visitor_ip', function( $ip ) { return $ip; }, 10, 1 );
add_filter( 'tsivibl_is_blocked', function( $blocked, $ip, $opts ) { return $blocked; }, 10, 3 );
add_filter( 'tsivibl_is_content_blocked', function( $blocked, $content, $opts ) { return $blocked; }, 10, 3 );
add_filter( 'tsivibl_blocked_domains', function( $domains, $opts ) { return $domains; }, 10, 2 );
add_filter( 'tsivibl_blocked_emails', function( $emails, $opts ) { return $emails; }, 10, 2 );
add_action( 'tsivibl_before_block_check', function( $ip, $opts ) {}, 10, 2 );
add_action( 'tsivibl_after_block_check', function( $blocked, $ip, $opts ) {}, 10, 3 );
add_action( 'tsivibl_block_triggered', function( $ip, $opts, $reason ) {}, 10, 3 );

// ==============================
// MAIN BLOCKING LOGIC
// ==============================
add_action( 'init', function() {
	// EXEMPT: Admin pages (non-AJAX) only.
	if ( is_admin() && ! wp_doing_ajax() ) {
		return;
	}
	// EXEMPT: Admin AJAX requests from logged-in editors/admins.
	if ( wp_doing_ajax() && is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
		return;
	}
	// EXEMPT: Logged-in users with edit caps on frontend.
	if ( is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
		return;
	}

	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	$ip = apply_filters( 'tsivibl_visitor_ip', $ip );

	$opts = tsivibl_get_settings();

	do_action( 'tsivibl_before_block_check', $ip, $opts );

	$is_blocked   = false;
	$block_reason = '';

	// IP BLOCKING.
	if ( ! empty( $opts['enable_ip_block'] ) ) {
		if ( in_array( $ip, $opts['blocked_ips'], true ) ) {
			$is_blocked   = true;
			$block_reason = 'IP Block';
		}
		if ( ! $is_blocked ) {
			foreach ( $opts['blocked_subnets'] as $subnet ) {
				if ( tsivibl_ip_in_range( $ip, $subnet ) ) {
					$is_blocked   = true;
					$block_reason = 'Subnet Block';
					break;
				}
			}
		}
	}

	// COUNTRY BLOCKING.
	if ( ! $is_blocked && ! empty( $opts['enable_country_block'] ) && ! empty( $opts['blocked_countries'] ) ) {
		$geo_key = 'tsivibl_geo_' . md5( $ip );
		$country = get_transient( $geo_key );
		if ( $country === false ) {
			$r = wp_remote_get(
				'http://ip-api.com/json/' . rawurlencode( $ip ) . '?fields=countryCode',
				[ 'timeout' => 5 ]
			);
			if ( ! is_wp_error( $r ) ) {
				$data    = json_decode( wp_remote_retrieve_body( $r ), true );
				$country = isset( $data['countryCode'] ) ? sanitize_text_field( $data['countryCode'] ) : '';
				set_transient( $geo_key, $country, DAY_IN_SECONDS );
			}
		}
		if ( in_array( $country, $opts['blocked_countries'], true ) ) {
			$is_blocked   = true;
			$block_reason = 'Country Block';
		}
	}

	// USER-AGENT BOT BLOCKING.
	if ( ! $is_blocked && ! empty( $opts['enable_bot_block'] ) && ! empty( $opts['blocked_agents'] ) ) {
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		foreach ( $opts['blocked_agents'] as $bad ) {
			if ( stripos( $user_agent, $bad ) !== false ) {
				$is_blocked   = true;
				$block_reason = 'User-Agent Block';
				break;
			}
		}
	}

	// RATE LIMITING.
	$request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
	if ( ! $is_blocked && ! empty( $opts['enable_rate_limit'] ) && 'POST' === $request_method ) {
		$rate_key = 'tsivibl_rate_' . md5( $ip );
		$attempts = get_transient( $rate_key );
		if ( $attempts === false ) {
			set_transient( $rate_key, 1, $opts['rate_period'] * MINUTE_IN_SECONDS );
		} elseif ( $attempts >= $opts['rate_max'] ) {
			$is_blocked   = true;
			$block_reason = 'Rate Limit';
		} else {
			set_transient( $rate_key, $attempts + 1, $opts['rate_period'] * MINUTE_IN_SECONDS );
		}
	}

	// ABUSEIPDB CHECK.
	if ( ! $is_blocked && ! empty( $opts['enable_abuseipdb'] ) && ! empty( $opts['abuseipdb_api_key'] ) ) {
		$cache_key  = 'tsivibl_abuse_' . md5( $ip );
		$abuse_data = get_transient( $cache_key );
		if ( $abuse_data === false ) {
			$url      = 'https://api.abuseipdb.com/api/v2/check?ipAddress=' . rawurlencode( $ip ) . '&maxAgeInDays=90';
			$response = wp_remote_get( $url, [
				'timeout' => 5,
				'headers' => [
					'Key'    => sanitize_text_field( $opts['abuseipdb_api_key'] ),
					'Accept' => 'application/json',
				],
			] );
			$is_bot = false;
			$score  = 0;
			if ( ! is_wp_error( $response ) ) {
				$body  = json_decode( wp_remote_retrieve_body( $response ), true );
				$score = isset( $body['data']['abuseConfidenceScore'] ) ? (int) $body['data']['abuseConfidenceScore'] : 0;
				if ( isset( $body['data']['reports'] ) ) {
					foreach ( $body['data']['reports'] as $report ) {
						$cat = isset( $report['categories'][0] ) ? (int) $report['categories'][0] : 0;
						if ( in_array( $cat, [ 21, 22, 23 ], true ) ) {
							$is_bot = true;
							break;
						}
					}
				}
			}
			$abuse_data = [ 'score' => $score, 'is_bot' => $is_bot ];
			set_transient( $cache_key, $abuse_data, DAY_IN_SECONDS );
		}
		if ( $abuse_data['score'] > 50 || $abuse_data['is_bot'] ) {
			$is_blocked   = true;
			$block_reason = 'AbuseIPDB Block';
		}
	}

	$is_blocked = apply_filters( 'tsivibl_is_blocked', $is_blocked, $ip, $opts );

	if ( $is_blocked ) {
		do_action( 'tsivibl_block_triggered', $ip, $opts, $block_reason );
		wp_die(
			esc_html__( 'Access blocked.', 'tsi-visitor-blocker' ),
			esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
			[ 'response' => 403 ]
		);
	}

	do_action( 'tsivibl_after_block_check', $is_blocked, $ip, $opts );

	// POST / FORM BLOCKING.
	if ( 'POST' === $request_method ) {
		if ( ! empty( $opts['enable_post_block'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- intentional: runs on all POST requests to block spam.
			if ( tsivibl_recursive_check( wp_unslash( $_POST ), $opts['blocked_domains'], $opts['blocked_emails'] ) ) {
				wp_die(
					esc_html__( 'Blocked content.', 'tsi-visitor-blocker' ),
					esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
					[ 'response' => 403 ]
				);
			}
		}
	}
} );

// ==============================
// COMMENT BLOCKING
// ==============================
add_filter( 'preprocess_comment', function( $data ) {
	$opts = tsivibl_get_settings();
	if ( empty( $opts['enable_comment_block'] ) ) {
		return $data;
	}

	$email   = strtolower( isset( $data['comment_author_email'] ) ? $data['comment_author_email'] : '' );
	$content = strtolower( isset( $data['comment_content'] ) ? $data['comment_content'] : '' );

	if ( in_array( $email, $opts['blocked_emails'], true ) ) {
		wp_die(
			esc_html__( 'Comment blocked.', 'tsi-visitor-blocker' ),
			esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
			[ 'response' => 403 ]
		);
	}
	foreach ( $opts['blocked_domains'] as $domain ) {
		if ( strpos( $content, strtolower( $domain ) ) !== false ) {
			wp_die(
				esc_html__( 'Comment blocked.', 'tsi-visitor-blocker' ),
				esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
				[ 'response' => 403 ]
			);
		}
	}
	return $data;
} );

// ==============================
// GET BLOCK RULES (for export)
// ==============================
function tsivibl_get_block_rules() {
	$settings = tsivibl_get_settings();
	return [
		'blocked_ips'       => $settings['blocked_ips'],
		'blocked_subnets'   => $settings['blocked_subnets'],
		'blocked_emails'    => $settings['blocked_emails'],
		'blocked_domains'   => $settings['blocked_domains'],
		'blocked_countries' => $settings['blocked_countries'],
		'blocked_agents'    => $settings['blocked_agents'],
	];
}
