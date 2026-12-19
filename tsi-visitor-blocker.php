<?php
/**
 * Plugin Name:       TSI Visitor Blocker
 * Plugin URI:        https://tsidigitalsolution.com/tsi-visitor-blocker
 * Description:       Block unwanted visitors, spam and bots by IP, subnet, country, email, domain and user-agent. Lightweight and easy to use.
 * Version:           1.5.0
 * Requires at least: 5.6
 * Requires PHP:      7.4
 * Author:            TSI Digital Solution
 * Author URI:        https://tsidigitalsolution.com
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       tsi-visitor-blocker
 * Domain Path:       /languages
 *
 * @package TSI_Visitor_Blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'TSIVIBL_VERSION', '1.5.0' );
define( 'TSIVIBL_PLUGIN_FILE', __FILE__ );
define( 'TSIVIBL_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'TSIVIBL_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'TSIVIBL_MENU_SLUG', 'tsi-visitor-blocker' );
define( 'TSIVIBL_SETTINGS_GROUP', 'tsivibl_settings_group' );

/**
 * Version of the add-on hooks (filters and actions). Add-ons can compare
 * against this before relying on a hook. Raised only when a hook changes
 * in a way that is not backwards compatible.
 */
define( 'TSIVIBL_ADDON_API', 1 );

require_once TSIVIBL_PLUGIN_DIR . 'includes/settings.php';
require_once TSIVIBL_PLUGIN_DIR . 'includes/blocker.php';

if ( is_admin() ) {
	require_once TSIVIBL_PLUGIN_DIR . 'includes/admin.php';
}
