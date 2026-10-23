<?php
/*
Plugin Name: TSI Visitor Blocker Loader
Description: Enforces TSI Visitor Blocker even if plugin is disabled.
Author: TSI Digital Solution
*/

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// If the normal plugin is active, do nothing.
if ( defined( 'TSIVIBL_ACTIVE' ) ) {
	return;
}

// Resolve the path relative to this file so it works regardless of plugin folder name.
$tsivibl_plugin_core = plugin_dir_path( __FILE__ ) . '../includes/core.php';

if ( file_exists( $tsivibl_plugin_core ) ) {
	require_once $tsivibl_plugin_core;
}
