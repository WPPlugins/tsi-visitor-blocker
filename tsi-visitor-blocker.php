<?php
/**
 * Plugin Name: TSI Visitor Blocker
 * Plugin URI:  https://tsidigitalsolution.com/tsi-visitor-blocker
 * Description: Advanced visitor, spam and abuse blocker by TSI Digital Solution. Block by IP, subnet, country, email, domain, user-agent, and more.
 * Version:     1.4.1
 * Author:      TSI Digital Solution
 * Author URI:  https://tsidigitalsolution.com
 * License:     GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: tsi-visitor-blocker
 * Domain Path: /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'TSIVIBL_ACTIVE', true );
define( 'TSIVIBL_VERSION', '1.4.1' );
define( 'TSIVIBL_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'TSIVIBL_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

// ==============================
// LOAD SETTINGS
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
	if ( is_admin() && ! wp_doing_ajax() ) {
		return;
	}
	if ( wp_doing_ajax() && is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
		return;
	}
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
	if ( 'POST' === $request_method && ! empty( $opts['enable_post_block'] ) ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- intentional: scans all POST submissions for spam.
		if ( tsivibl_recursive_check( wp_unslash( $_POST ), $opts['blocked_domains'], $opts['blocked_emails'] ) ) {
			wp_die(
				esc_html__( 'Blocked content.', 'tsi-visitor-blocker' ),
				esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
				[ 'response' => 403 ]
			);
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

// ==============================
// ENQUEUE ADMIN STYLES
// ==============================
add_action( 'admin_enqueue_scripts', function( $hook ) {
	if ( false === strpos( $hook, 'tsi-visitor-blocker' ) ) {
		return;
	}
	wp_enqueue_style(
		'tsivibl-admin',
		TSIVIBL_PLUGIN_URL . 'assets/admin.css',
		[],
		TSIVIBL_VERSION
	);
} );

// ==============================
// ADMIN MENU
// ==============================
add_action( 'admin_menu', function() {
	add_options_page(
		esc_html__( 'TSI Visitor Blocker', 'tsi-visitor-blocker' ),
		esc_html__( 'TSI Visitor Blocker', 'tsi-visitor-blocker' ),
		'manage_options',
		'tsi-visitor-blocker',
		'tsivibl_render_settings_page'
	);
} );

// ==============================
// REGISTER SETTINGS
// ==============================
add_action( 'admin_init', function() {
	$settings = [
		'tsivibl_blocked_ips',
		'tsivibl_blocked_subnets',
		'tsivibl_blocked_emails',
		'tsivibl_blocked_domains',
		'tsivibl_blocked_countries',
		'tsivibl_blocked_agents',
		'tsivibl_abuseipdb_api_key',
		'tsivibl_enable_ip_block',
		'tsivibl_enable_country_block',
		'tsivibl_enable_post_block',
		'tsivibl_enable_comment_block',
		'tsivibl_enable_bot_block',
		'tsivibl_enable_rate_limit',
		'tsivibl_enable_abuseipdb',
		'tsivibl_rate_max',
		'tsivibl_rate_period',
	];

	foreach ( $settings as $setting ) {
		register_setting(
			'tsivibl_settings_group',
			$setting,
			[
				'sanitize_callback' => function( $input ) use ( $setting ) {
					return tsivibl_sanitize_setting( $input, $setting );
				},
			]
		);
	}
} );

// ==============================
// SANITIZE SETTINGS
// ==============================
function tsivibl_sanitize_setting( $input, $setting ) {

	// Blocked IPs – validate each line as a real IP address.
	if ( 'tsivibl_blocked_ips' === $setting ) {
		$lines = array_filter( array_map( 'trim', explode( "\n", (string) $input ) ) );
		$lines = array_filter( $lines, function( $l ) {
			return (bool) filter_var( $l, FILTER_VALIDATE_IP );
		} );
		return implode( "\n", array_unique( array_values( $lines ) ) );
	}

	// Blocked subnets – basic CIDR format check.
	if ( 'tsivibl_blocked_subnets' === $setting ) {
		$lines = array_filter( array_map( 'trim', explode( "\n", (string) $input ) ) );
		$lines = array_filter( $lines, function( $l ) {
			return (bool) preg_match( '/^[\da-fA-F.:]+\/\d+$/', $l );
		} );
		return implode( "\n", array_unique( array_values( $lines ) ) );
	}

	// Blocked emails – validate each line as an email address.
	if ( 'tsivibl_blocked_emails' === $setting ) {
		$lines = array_filter( array_map( 'trim', explode( "\n", (string) $input ) ) );
		$lines = array_filter( $lines, function( $l ) {
			return (bool) filter_var( $l, FILTER_VALIDATE_EMAIL );
		} );
		return implode( "\n", array_unique( array_values( $lines ) ) );
	}

	// Blocked countries – enforce two-letter uppercase ISO codes.
	if ( 'tsivibl_blocked_countries' === $setting ) {
		$lines = array_filter( array_map( 'trim', explode( "\n", (string) $input ) ) );
		$lines = array_map( 'strtoupper', $lines );
		$lines = array_filter( $lines, function( $l ) {
			return (bool) preg_match( '/^[A-Z]{2}$/', $l );
		} );
		return implode( "\n", array_unique( array_values( $lines ) ) );
	}

	// Blocked domains and user-agents – sanitize each line as plain text.
	if ( in_array( $setting, [ 'tsivibl_blocked_domains', 'tsivibl_blocked_agents' ], true ) ) {
		$lines = array_filter( array_map( function( $l ) {
			return sanitize_text_field( trim( $l ) );
		}, explode( "\n", (string) $input ) ) );
		return implode( "\n", array_unique( array_values( $lines ) ) );
	}

	// Integer settings.
	if ( in_array( $setting, [ 'tsivibl_rate_max', 'tsivibl_rate_period' ], true ) ) {
		$val = absint( $input );
		return $val < 1 ? 10 : $val;
	}

	// Boolean toggles.
	if ( in_array( $setting, [
		'tsivibl_enable_ip_block',
		'tsivibl_enable_country_block',
		'tsivibl_enable_post_block',
		'tsivibl_enable_comment_block',
		'tsivibl_enable_bot_block',
		'tsivibl_enable_rate_limit',
		'tsivibl_enable_abuseipdb',
	], true ) ) {
		return ! empty( $input ) ? 1 : 0;
	}

	// AbuseIPDB API key.
	if ( 'tsivibl_abuseipdb_api_key' === $setting ) {
		return sanitize_text_field( trim( wp_strip_all_tags( (string) $input ) ) );
	}

	return sanitize_text_field( (string) $input );
}

// ==============================
// EXPORT HANDLER
// ==============================
add_action( 'admin_post_tsivibl_export', function() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Unauthorized', 'tsi-visitor-blocker' ) );
	}
	check_admin_referer( 'tsivibl_export_nonce' );

	$data = tsivibl_get_block_rules();
	$date = gmdate( 'Y-m-d-H-i' );
	header( 'Content-Type: application/json' );
	header( 'Content-Disposition: attachment; filename=tsi-visitor-blocker-' . $date . '.json' );
	echo wp_json_encode( $data, JSON_PRETTY_PRINT );
	exit;
} );

// ==============================
// IMPORT HANDLER
// ==============================
add_action( 'admin_post_tsivibl_import', function() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Unauthorized', 'tsi-visitor-blocker' ) );
	}
	check_admin_referer( 'tsivibl_import_nonce' );

	if ( empty( $_FILES['tsivibl_import_file']['tmp_name'] ) ) {
		wp_safe_redirect( admin_url( 'admin.php?page=tsi-visitor-blocker&import=fail' ) );
		exit;
	}

	$file = isset( $_FILES['tsivibl_import_file']['tmp_name'] )
		? sanitize_text_field( wp_unslash( $_FILES['tsivibl_import_file']['tmp_name'] ) )
		: '';

	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading a local tmp file.
	$raw = file_get_contents( $file );
	if ( false === $raw ) {
		wp_safe_redirect( admin_url( 'admin.php?page=tsi-visitor-blocker&import=error' ) );
		exit;
	}

	$data = json_decode( $raw, true );
	if ( ! is_array( $data ) ) {
		wp_safe_redirect( admin_url( 'admin.php?page=tsi-visitor-blocker&import=invalid' ) );
		exit;
	}

	// Support old format: extract 'settings' if present.
	$settings = ( isset( $data['settings'] ) && is_array( $data['settings'] ) ) ? $data['settings'] : $data;

	$replace = ! empty( $_POST['tsivibl_replace'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

	$list_keys = [
		'blocked_ips',
		'blocked_subnets',
		'blocked_emails',
		'blocked_domains',
		'blocked_countries',
		'blocked_agents',
	];

	$imported_count = 0;

	foreach ( $list_keys as $key ) {
		if ( ! isset( $settings[ $key ] ) ) {
			continue;
		}
		$value = $settings[ $key ];
		if ( is_string( $value ) ) {
			$value = array_filter( array_map( 'trim', explode( "\n", $value ) ) );
		} elseif ( ! is_array( $value ) ) {
			continue;
		}

		$option_key = 'tsivibl_' . $key;
		$existing   = $replace ? [] : get_option( $option_key, [] );
		if ( is_string( $existing ) ) {
			$existing = array_filter( array_map( 'trim', explode( "\n", $existing ) ) );
		} elseif ( ! is_array( $existing ) ) {
			$existing = [];
		}

		$merged        = array_unique( array_merge( $existing, array_values( $value ) ) );
		$merged_string = implode( "\n", $merged );

		// Run through the sanitizer before storing.
		update_option( $option_key, tsivibl_sanitize_setting( $merged_string, $option_key ) );
		$imported_count += count( $merged );
	}

	// Numeric settings.
	foreach ( [ 'rate_max', 'rate_period' ] as $key ) {
		if ( isset( $settings[ $key ] ) ) {
			$val = absint( $settings[ $key ] );
			update_option( 'tsivibl_' . $key, $val < 1 ? 10 : $val );
		}
	}

	// AbuseIPDB API key.
	if ( isset( $settings['abuseipdb_api_key'] ) ) {
		update_option( 'tsivibl_abuseipdb_api_key', sanitize_text_field( trim( wp_strip_all_tags( $settings['abuseipdb_api_key'] ) ) ) );
	}

	// Boolean toggles.
	foreach ( [
		'enable_ip_block',
		'enable_country_block',
		'enable_post_block',
		'enable_comment_block',
		'enable_bot_block',
		'enable_rate_limit',
		'enable_abuseipdb',
	] as $key ) {
		if ( isset( $settings[ $key ] ) ) {
			update_option( 'tsivibl_' . $key, ! empty( $settings[ $key ] ) ? 1 : 0 );
		}
	}

	wp_safe_redirect( admin_url( 'admin.php?page=tsi-visitor-blocker&import=success&count=' . absint( $imported_count ) ) );
	exit;
} );

// ==============================
// ADMIN SETTINGS PAGE
// ==============================
function tsivibl_render_settings_page() {
	$opts          = tsivibl_get_settings();
	$import_status = isset( $_GET['import'] ) ? sanitize_text_field( wp_unslash( $_GET['import'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

	// Shared inline styles as PHP variables to keep HTML readable.
	$s_card    = 'background:#fff;border:1px solid #c3c4c7;border-radius:4px;padding:16px;margin-bottom:14px;box-shadow:0 1px 3px rgba(0,0,0,.06);box-sizing:border-box;';
	$s_label   = 'display:block;font-size:13px;font-weight:600;color:#1d2327;margin-bottom:8px;';
	$s_ta      = 'display:block;width:100%;min-height:100px;font-size:12px;font-family:Consolas,Monaco,monospace;border:1px solid #8c8f94;border-radius:3px;padding:8px 10px;box-sizing:border-box;resize:vertical;background:#f6f7f7;color:#1d2327;line-height:1.6;';
	$s_input   = 'display:block;width:100%;font-size:13px;border:1px solid #8c8f94;border-radius:3px;padding:7px 10px;box-sizing:border-box;background:#f6f7f7;color:#1d2327;';
	$s_desc    = 'margin:8px 0 0;font-size:12px;color:#646970;line-height:1.5;';
	$s_title   = 'font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:#2271b1;margin:0 0 14px;padding-bottom:8px;border-bottom:2px solid #2271b1;';
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'TSI Visitor Blocker', 'tsi-visitor-blocker' ); ?></h1>
		<p style="color:#646970;margin-bottom:16px;"><?php esc_html_e( 'Block visitors by IP, subnet, country, email, domain, user-agent, and more.', 'tsi-visitor-blocker' ); ?></p>

		<?php if ( ! empty( $import_status ) ) : ?>
			<?php
			$messages = [
				'success' => esc_html__( 'Settings imported successfully.', 'tsi-visitor-blocker' ),
				'invalid' => esc_html__( 'Invalid JSON file – please check the format.', 'tsi-visitor-blocker' ),
				'error'   => esc_html__( 'Could not read the uploaded file.', 'tsi-visitor-blocker' ),
				'fail'    => esc_html__( 'No file was uploaded.', 'tsi-visitor-blocker' ),
				'no_data' => esc_html__( 'No valid block data found.', 'tsi-visitor-blocker' ),
			];
			$msg  = isset( $messages[ $import_status ] ) ? $messages[ $import_status ] : esc_html__( 'Import failed.', 'tsi-visitor-blocker' );
			$type = ( 'success' === $import_status ) ? 'success' : 'error';
			if ( 'success' === $import_status && isset( $_GET['count'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				/* translators: %d: number of items imported */
				$msg .= ' (' . sprintf( esc_html__( '%d items imported', 'tsi-visitor-blocker' ), absint( $_GET['count'] ) ) . ')'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			}
			?>
			<div class="notice notice-<?php echo esc_attr( $type ); ?> is-dismissible">
				<p><?php echo esc_html( $msg ); ?></p>
			</div>
		<?php endif; ?>

		<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>" id="tsivibl_main_form">
			<?php settings_fields( 'tsivibl_settings_group' ); ?>

			<!-- TOP ROW: toggles left, buttons right -->
			<div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px 16px;background:#fff;padding:14px 18px;border:1px solid #c3c4c7;border-radius:4px;margin-bottom:20px;box-shadow:0 1px 3px rgba(0,0,0,.06);">
				<div style="display:flex;flex-wrap:wrap;gap:8px 18px;flex:1 1 auto;align-items:center;">
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_ip_block" value="1" <?php checked( $opts['enable_ip_block'], 1 ); ?>> <?php esc_html_e( 'IP Block', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_country_block" value="1" <?php checked( $opts['enable_country_block'], 1 ); ?>> <?php esc_html_e( 'Country Block', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_bot_block" value="1" <?php checked( $opts['enable_bot_block'], 1 ); ?>> <?php esc_html_e( 'Bot Block (UA)', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_rate_limit" value="1" <?php checked( $opts['enable_rate_limit'], 1 ); ?>> <?php esc_html_e( 'Rate Limit', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_abuseipdb" value="1" <?php checked( $opts['enable_abuseipdb'], 1 ); ?>> <?php esc_html_e( 'AbuseIPDB', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_post_block" value="1" <?php checked( $opts['enable_post_block'], 1 ); ?>> <?php esc_html_e( 'Form Block', 'tsi-visitor-blocker' ); ?></label>
					<label style="display:flex;align-items:center;gap:5px;font-size:13px;font-weight:500;cursor:pointer;"><input type="checkbox" name="tsivibl_enable_comment_block" value="1" <?php checked( $opts['enable_comment_block'], 1 ); ?>> <?php esc_html_e( 'Comment Block', 'tsi-visitor-blocker' ); ?></label>
				</div>
				<div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">
					<?php submit_button( esc_html__( 'Save Changes', 'tsi-visitor-blocker' ), 'primary', 'submit', false ); ?>
					<a href="<?php echo esc_url( admin_url( 'admin-post.php?action=tsivibl_export&_wpnonce=' . wp_create_nonce( 'tsivibl_export_nonce' ) ) ); ?>" class="button button-secondary"><?php esc_html_e( 'Export', 'tsi-visitor-blocker' ); ?></a>
				</div>
			</div>

			<!-- TWO-COLUMN GRID -->
			<div style="display:grid;grid-template-columns:1fr 1fr;gap:24px 40px;margin-top:4px;">

				<!-- LEFT COLUMN -->
				<div>
					<p style="<?php echo esc_attr( $s_title ); ?>"><?php esc_html_e( 'Network & Bot Rules', 'tsi-visitor-blocker' ); ?></p>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_ips" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked IPs', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_ips" name="tsivibl_blocked_ips" rows="5" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_ips'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'One IPv4 or IPv6 address per line.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_subnets" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked Subnets (CIDR)', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_subnets" name="tsivibl_blocked_subnets" rows="4" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_subnets'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'One subnet per line, e.g. 192.168.1.0/24. Blocks entire IP ranges.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_countries" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked Countries (ISO)', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_countries" name="tsivibl_blocked_countries" rows="3" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_countries'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'Two-letter ISO codes, e.g. RU, CN, IR. Requires Country Block enabled.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_agents" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked User-Agents', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_agents" name="tsivibl_blocked_agents" rows="3" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_agents'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'One bot name per line, e.g. AhrefsBot. Requires Bot Block enabled.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Rate Limit', 'tsi-visitor-blocker' ); ?></label>
						<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
							<input type="number" id="tsivibl_rate_max" name="tsivibl_rate_max" value="<?php echo esc_attr( $opts['rate_max'] ); ?>" min="1" step="1" style="width:70px;font-size:13px;border:1px solid #8c8f94;border-radius:3px;padding:6px 8px;text-align:center;">
							<span style="font-size:13px;color:#50575e;"><?php esc_html_e( 'requests within', 'tsi-visitor-blocker' ); ?></span>
							<input type="number" id="tsivibl_rate_period" name="tsivibl_rate_period" value="<?php echo esc_attr( $opts['rate_period'] ); ?>" min="1" step="1" style="width:70px;font-size:13px;border:1px solid #8c8f94;border-radius:3px;padding:6px 8px;text-align:center;">
							<span style="font-size:13px;color:#50575e;"><?php esc_html_e( 'minutes', 'tsi-visitor-blocker' ); ?></span>
						</div>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'Requires Rate Limit enabled. Blocks IPs that exceed the threshold on POST requests.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_abuseipdb_api_key" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'AbuseIPDB API Key', 'tsi-visitor-blocker' ); ?></label>
						<input type="text" id="tsivibl_abuseipdb_api_key" name="tsivibl_abuseipdb_api_key" value="<?php echo esc_attr( $opts['abuseipdb_api_key'] ); ?>" style="<?php echo esc_attr( $s_input ); ?>">
						<p style="<?php echo esc_attr( $s_desc ); ?>">
							<?php
							printf(
								/* translators: %s: link to abuseipdb.com */
								esc_html__( 'Get a free key at %s. Requires AbuseIPDB enabled.', 'tsi-visitor-blocker' ),
								'<a href="https://www.abuseipdb.com" target="_blank" rel="noopener noreferrer">abuseipdb.com</a>'
							);
							?>
						</p>
					</div>
				</div>

				<!-- RIGHT COLUMN -->
				<div>
					<p style="<?php echo esc_attr( $s_title ); ?>"><?php esc_html_e( 'Email & Content Rules', 'tsi-visitor-blocker' ); ?></p>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_emails" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked Emails', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_emails" name="tsivibl_blocked_emails" rows="10" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_emails'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'One email address per line. Blocks specific senders in forms and comments.', 'tsi-visitor-blocker' ); ?></p>
					</div>

					<div style="<?php echo esc_attr( $s_card ); ?>">
						<label for="tsivibl_blocked_domains" style="<?php echo esc_attr( $s_label ); ?>"><?php esc_html_e( 'Blocked Domains', 'tsi-visitor-blocker' ); ?></label>
						<textarea id="tsivibl_blocked_domains" name="tsivibl_blocked_domains" rows="10" style="<?php echo esc_attr( $s_ta ); ?>"><?php echo esc_textarea( implode( "\n", $opts['blocked_domains'] ) ); ?></textarea>
						<p style="<?php echo esc_attr( $s_desc ); ?>"><?php esc_html_e( 'One domain per line, e.g. tempmail.com. Blocks all emails from that domain.', 'tsi-visitor-blocker' ); ?></p>
					</div>
				</div>
			</div>

			<!-- SAVE BUTTON BOTTOM -->
			<div style="margin-top:20px;padding-top:16px;border-top:1px solid #c3c4c7;">
				<?php submit_button( esc_html__( 'Save Changes', 'tsi-visitor-blocker' ), 'primary', 'submit', false ); ?>
			</div>
		</form>

		<!-- IMPORT SECTION -->
		<div style="margin-top:24px;padding:14px 18px;background:#fff;border:1px solid #c3c4c7;border-radius:4px;display:flex;flex-wrap:wrap;align-items:center;gap:12px 20px;box-shadow:0 1px 2px rgba(0,0,0,.04);">
			<strong style="font-size:13px;"><?php esc_html_e( 'Import Settings:', 'tsi-visitor-blocker' ); ?></strong>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" enctype="multipart/form-data" id="tsivibl_import_form" style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;">
				<?php wp_nonce_field( 'tsivibl_import_nonce' ); ?>
				<input type="hidden" name="action" value="tsivibl_import">
				<input type="file" name="tsivibl_import_file" accept=".json" required id="tsivibl_import_file">
				<label style="display:flex;align-items:center;gap:5px;font-size:13px;"><input type="checkbox" name="tsivibl_replace" value="1"> <?php esc_html_e( 'Replace existing', 'tsi-visitor-blocker' ); ?></label>
				<?php submit_button( esc_html__( 'Import', 'tsi-visitor-blocker' ), 'secondary', 'submit', false ); ?>
				<span style="font-size:12px;color:#646970;"><?php esc_html_e( 'Upload a JSON file exported from this plugin.', 'tsi-visitor-blocker' ); ?></span>
			</form>
		</div>

		<p style="text-align:center;color:#646970;margin-top:30px;font-size:12px;">
			<?php
			printf(
				/* translators: %s: link to tsidigitalsolution.com */
				esc_html__( 'TSI Visitor Blocker by %s', 'tsi-visitor-blocker' ),
				'<strong><a href="https://tsidigitalsolution.com" target="_blank" rel="noopener noreferrer">TSI Digital Solution</a></strong>'
			);
			?>
		</p>
	</div>
	<?php
}
