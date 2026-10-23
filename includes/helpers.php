<?php
/**
 * TSI Visitor Blocker – Helpers
 * Used by core.php
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * =====================================
 * Get real visitor IP (Cloudflare safe)
 * =====================================
 */
function tsivibl_get_visitor_ip() {

    // FIXED: Added wp_unslash() and sanitize_text_field()
    $sources = [
        'HTTP_CF_CONNECTING_IP', // Cloudflare
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'REMOTE_ADDR',
    ];

    foreach ( $sources as $source ) {
        if ( isset( $_SERVER[ $source ] ) && ! empty( $_SERVER[ $source ] ) ) {
            $ips = explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $source ] ) ) );
            $ip  = trim( $ips[0] );

            if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                return $ip;
            }
        }
    }

    return '';
}

/**
 * =====================================
 * Normalize textarea lists
 * =====================================
 */
function tsivibl_parse_list( $value, $case = 'lower' ) {

    if ( empty( $value ) ) {
        return [];
    }

    if ( ! is_string( $value ) ) {
        return [];
    }

    $lines = preg_split( '/\r\n|\r|\n/', $value );
    $clean = [];

    foreach ( $lines as $line ) {
        $line = trim( $line );
        if ( $line === '' ) {
            continue;
        }

        if ( $case === 'lower' ) {
            $line = strtolower( $line );
        } elseif ( $case === 'upper' ) {
            $line = strtoupper( $line );
        }

        $clean[] = $line;
    }

    return array_unique( $clean );
}

/**
 * =====================================
 * Extract domain from email
 * =====================================
 */
function tsivibl_get_email_domain( $email ) {
    if ( ! is_string( $email ) || empty( $email ) ) {
        return '';
    }
    $domain = substr( strrchr( $email, '@' ), 1 );
    return $domain ? strtolower( $domain ) : '';
}

/**
 * =====================================
 * Country lookup (cached)
 * =====================================
 */
function tsivibl_get_country_code( $ip ) {

    if ( empty( $ip ) ) {
        return '';
    }

    $cache_key = 'tsivibl_geo_' . md5( $ip );
    $country   = get_transient( $cache_key );

    if ( $country !== false ) {
        return $country;
    }

    $response = wp_remote_get(
        "http://ip-api.com/json/{$ip}",
        [ 'timeout' => 5 ]
    );

    if ( is_wp_error( $response ) ) {
        return '';
    }

    $data = json_decode( wp_remote_retrieve_body( $response ), true );
    $country = strtoupper( $data['countryCode'] ?? '' );

    if ( ! empty( $country ) ) {
        set_transient( $cache_key, $country, DAY_IN_SECONDS );
    }

    return $country;
}

/**
 * =====================================
 * Logging (optional)
 * =====================================
 */
function tsivibl_log_event( $type, $message, $ip = '' ) {

    $logs = get_option( 'tsivibl_logs', [] );

    if ( ! is_array( $logs ) ) {
        $logs = [];
    }

    $logs[] = [
        'time'    => current_time( 'mysql' ),
        'ip'      => $ip ? sanitize_text_field( $ip ) : tsivibl_get_visitor_ip(),
        'type'    => sanitize_text_field( $type ),
        'message' => sanitize_text_field( $message ),
    ];

    // Keep last 300 entries
    if ( count( $logs ) > 300 ) {
        $logs = array_slice( $logs, -300 );
    }

    update_option( 'tsivibl_logs', $logs );
}

/**
 * =====================================
 * Get logs (with pagination)
 * =====================================
 */
function tsivibl_get_logs( $limit = 50, $offset = 0 ) {
    $logs = get_option( 'tsivibl_logs', [] );
    if ( ! is_array( $logs ) ) {
        $logs = [];
    }
    return array_slice( $logs, $offset, $limit );
}

/**
 * =====================================
 * Clear logs
 * =====================================
 */
function tsivibl_clear_logs() {
    delete_option( 'tsivibl_logs' );
}

/**
 * =====================================
 * Centralized block handler
 * =====================================
 */
function tsivibl_block( $reason = 'Access blocked.' ) {

    if ( is_admin() && ! wp_doing_ajax() ) {
        return;
    }

    // FIXED: Use wp_die with proper escaping
    status_header( 403 );
    wp_die(
        esc_html( $reason ),
        esc_html__( 'Blocked', 'tsi-visitor-blocker' ),
        [ 'response' => 403 ]
    );
}

/**
 * =====================================
 * IP in range (IPv4 + IPv6)
 * =====================================
 */
function tsivibl_ip_in_range( $ip, $range ) {
    if ( strpos( $range, '/' ) === false ) {
        return $ip === $range;
    }

    list( $range_ip, $prefix ) = explode( '/', $range, 2 );
    $bin_ip = inet_pton( $ip );
    $bin_range = inet_pton( $range_ip );

    if ( ! $bin_ip || ! $bin_range ) {
        return false;
    }

    $bytes = ceil( (int) $prefix / 8 );
    return substr( unpack( 'H*', $bin_ip )[1], 0, $bytes * 2 ) ===
           substr( unpack( 'H*', $bin_range )[1], 0, $bytes * 2 );
}

/**
 * =====================================
 * Check if content contains blocked domain
 * =====================================
 */
function tsivibl_contains_blocked_domain( $content, $blocked_domains ) {
    if ( empty( $content ) || empty( $blocked_domains ) ) {
        return false;
    }

    $content = strtolower( $content );
    foreach ( $blocked_domains as $domain ) {
        if ( strpos( $content, strtolower( $domain ) ) !== false ) {
            return true;
        }
    }
    return false;
}

/**
 * =====================================
 * Check if string is valid email and blocked
 * =====================================
 */
function tsivibl_is_blocked_email( $email, $blocked_emails, $blocked_domains ) {
    if ( empty( $email ) || ! is_string( $email ) ) {
        return false;
    }

    $email = strtolower( trim( $email ) );
    $domain = tsivibl_get_email_domain( $email );

    if ( empty( $domain ) ) {
        return false;
    }

    // Check exact email match
    if ( in_array( $email, $blocked_emails, true ) ) {
        return true;
    }

    // Check domain match
    if ( in_array( $domain, $blocked_domains, true ) ) {
        return true;
    }

    return false;
}

/**
 * =====================================
 * Recursive scan for blocked content
 * =====================================
 */
function tsivibl_recursive_scan( $data, $blocked_domains, $blocked_emails ) {
    foreach ( $data as $key => $value ) {
        if ( is_array( $value ) ) {
            if ( tsivibl_recursive_scan( $value, $blocked_domains, $blocked_emails ) ) {
                return true;
            }
        } elseif ( is_string( $value ) ) {
            // Check for blocked domain anywhere in string
            if ( tsivibl_contains_blocked_domain( $value, $blocked_domains ) ) {
                return true;
            }

            // Check if it's an email
            if ( filter_var( $value, FILTER_VALIDATE_EMAIL ) ) {
                if ( tsivibl_is_blocked_email( $value, $blocked_emails, $blocked_domains ) ) {
                    return true;
                }
            }
        }
    }
    return false;
}