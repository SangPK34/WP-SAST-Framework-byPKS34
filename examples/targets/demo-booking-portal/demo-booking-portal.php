<?php
/**
 * Plugin Name: Demo Booking Portal
 * Description: Synthetic WordPress plugin fixture for static security analysis benchmarking.
 * Version: 1.1.0
 * Author: PKS34 Security QA Showcase
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'DEMO_BOOKING_PORTAL_VERSION', '1.1.0' );
define( 'DEMO_BOOKING_PORTAL_DIR', plugin_dir_path( __FILE__ ) );
define( 'DEMO_BOOKING_PORTAL_URL', plugin_dir_url( __FILE__ ) );

require_once DEMO_BOOKING_PORTAL_DIR . 'includes/class-booking-controller.php';

/**
 * Enqueue public booking widget assets on all frontend pages.
 * Defect (Nonce Leak): Exposes demo_booking_nonce to unauthenticated visitors and Subscribers.
 */
function demo_booking_enqueue_public_assets() {
    wp_enqueue_script(
        'demo-booking-widget',
        DEMO_BOOKING_PORTAL_URL . 'assets/js/portal-widget.js',
        array(),
        DEMO_BOOKING_PORTAL_VERSION,
        true
    );
    wp_localize_script( 'demo-booking-widget', 'demoBookingCfg', array( 'nonce' => wp_create_nonce( 'demo_booking_nonce' ) ) );
}
add_action( 'wp_enqueue_scripts', 'demo_booking_enqueue_public_assets' );

/**
 * Initialize plugin request controller.
 */
function demo_booking_portal_boot() {
    new Demo_Booking_Controller();
}
add_action( 'plugins_loaded', 'demo_booking_portal_boot' );
