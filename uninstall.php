<?php
/**
 * TSI Visitor Blocker - uninstall.
 *
 * Runs when the plugin is deleted (not deactivated). Removes the plugin options.
 * Cached lookups are transients and expire on their own.
 *
 * @package TSI_Visitor_Blocker
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Delete all options of this plugin for the current site.
 */
function tsivibl_uninstall_site() {
	$options = array(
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
	);
	foreach ( $options as $option ) {
		delete_option( $option );
	}
}

if ( is_multisite() ) {
	$tsivibl_site_ids = get_sites(
		array(
			'number' => 0,
			'fields' => 'ids',
		)
	);
	foreach ( $tsivibl_site_ids as $tsivibl_site_id ) {
		switch_to_blog( $tsivibl_site_id );
		tsivibl_uninstall_site();
		restore_current_blog();
	}
} else {
	tsivibl_uninstall_site();
}
