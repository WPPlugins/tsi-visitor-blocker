<?php
/**
 * TSI Visitor Blocker - Uninstall Handler
 *
 * Runs when the plugin is deleted (not deactivated).
 * Removes all plugin options and transients.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Remove all plugin data on uninstall.
 */
function tsivibl_uninstall() {
	$tsivibl_options = [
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
		'tsivibl_logs',
	];

	// Single site cleanup.
	foreach ( $tsivibl_options as $tsivibl_option ) {
		delete_option( $tsivibl_option );
	}

	// Multisite cleanup.
	if ( function_exists( 'is_multisite' ) && is_multisite() ) {
		$tsivibl_sites = get_sites( [ 'number' => 0, 'fields' => 'ids' ] );
		foreach ( $tsivibl_sites as $tsivibl_blog_id ) {
			switch_to_blog( $tsivibl_blog_id );
			foreach ( $tsivibl_options as $tsivibl_option ) {
				delete_option( $tsivibl_option );
			}
			restore_current_blog();
		}
	}
}

tsivibl_uninstall();
